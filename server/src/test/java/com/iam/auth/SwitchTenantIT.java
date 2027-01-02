package com.iam.auth;

import java.sql.Timestamp;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.client.ClientIds;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.iam.support.Memberships.stateKey;
import static com.iam.support.Memberships.current;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

class SwitchTenantIT extends WebAuthFixture {
    @Autowired AccessTokenVerifier verifier;
    @Autowired PlatformTransactionManager manager;

    @Test
    void switchCannotMintANewAuthenticationSequenceToCrossTargetFloor() {
        UUID source = tenant("MEMBER",0);
        UUID target = tenant("MEMBER",1);
        remember(source);
        var token = businessSession(source).accessToken();
        var claims = verifier.verify(token.getTokenValue(), token.getAudience().getFirst());
        jdbc.update("""
                INSERT INTO iam_authz_state(tenant_id,membership_id,product_id,reauth_floor)
                SELECT tenant_id,id,?,nextval('iam_authn_order') FROM iam_account_tenant WHERE tenant_id=?
                """,product,target);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> sessions.switchTenant(claims,target))
                .hasMessage("SESSION_REVOKED");
        assertThat(recent()).isEqualTo(source);
        var fresh = businessSession(source).accessToken();
        var switched = sessions.switchTenant(verifier.verify(fresh.getTokenValue(),fresh.getAudience().getFirst()),target);
        assertThat(switched.accessToken().getClaimAsString("tenant_id")).isEqualTo(target.toString());
        assertThat(jdbc.queryForObject("SELECT count(DISTINCT authn_seq) FROM iam_refresh_session WHERE account_id=?",
                Integer.class,account)).isEqualTo(2);
    }

    private UUID recent() {
        return jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?",
                UUID.class, account, product);
    }

    private void remember(UUID tenant) {
        insertPreference(product, tenant);
    }

    private void onlySource(UUID source) {
        assertThat(jdbc.queryForList("SELECT tenant_id FROM iam_refresh_session WHERE account_id=?", UUID.class, account))
                .containsExactly(source);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session JOIN iam_refresh_token USING(session_id)
                WHERE account_id=? AND status='ACTIVE' AND consumed_at IS NULL
                """, Integer.class, account)).isOne();
        assertThat(recent()).isEqualTo(source);
    }

    private String refresh(String raw) throws Exception {
        var response = token(Map.of("grant_type", "refresh_token", "refresh_token", raw), clientSecret);
        assertThat(response.statusCode()).isEqualTo(200);
        return json.readTree(response.body()).get("access_token").asText();
    }

    @Test
    void temporaryProtectionAllowsRetryWithTheSameSourceAndRefreshToken() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        remember(source);
        var original = businessSession(source);
        String at = original.accessToken().getTokenValue();
        String raw = original.refreshToken().getTokenValue();
        for (String key : Set.of(AuthStateKey.org(source).value(),
                AuthStateKey.authorization(source, current(jdbc, account, source).id(), product).value())) {
            jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())", key);
            try {
                var rotation = token(Map.of("grant_type", "refresh_token", "refresh_token", raw), clientSecret);
                assertThat(rotation.statusCode()).isEqualTo(503);
                assertThat(rotation.body()).contains("AUTH_STATE_UNAVAILABLE").doesNotContain("invalid_grant");
                var switched = switchTenant(at, target);
                assertThat(switched.statusCode()).isEqualTo(503);
                assertThat(switched.body()).contains("AUTH_STATE_UNAVAILABLE").doesNotContain("SESSION_REVOKED");
                onlySource(source);
                assertThat(jdbc.queryForObject("SELECT last_refresh_at IS NULL FROM iam_refresh_session WHERE account_id=?",
                        Boolean.class, account)).isTrue();
            } finally {
                jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
            }
        }
        assertThat(switchTenant(at, target).statusCode()).isEqualTo(200);
        assertThat(verifier.verifyForAudit(refresh(raw)).tenant()).isEqualTo(source);
    }

    @Test
    void sameTenantSwitchWaitsForAuthorizationBeforeLockingTheSourceSession() throws Exception {
        UUID tenant = tenant("MEMBER", 0);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", tenant);
        String at = businessSession(tenant).accessToken().getTokenValue();
        var source = verifier.verifyForAudit(at);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var response = new TransactionTemplate(manager).execute(tx -> {
                jdbc.query("SELECT tenant_id FROM iam_org_state WHERE tenant_id=? FOR UPDATE", row -> {}, tenant);
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var result = worker.submit(() -> switchTenant(at, tenant));
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                // 模拟改权事务。切企等待组织行时，撤销方应能立即取得会话锁。
                jdbc.update("""
                        UPDATE iam_authz_state SET authz_version=authz_version+1,reauth_floor=nextval('iam_authn_order')
                        WHERE tenant_id=? AND membership_id=? AND product_id=?
                        """, tenant, source.membership(), product);
                jdbc.query("SELECT session_id FROM iam_refresh_session WHERE session_id=? FOR UPDATE NOWAIT",
                        row -> {}, source.sid());
                jdbc.update("""
                        UPDATE iam_refresh_session SET status='REVOKED',revoked_at=now(),revoke_reason='AUTHORIZATION_CHANGED'
                        WHERE session_id=?
                        """, source.sid());
                return result;
            });
            var rejected = response.get(15, TimeUnit.SECONDS);
            assertThat(rejected.statusCode()).isEqualTo(401);
            assertThat(rejected.body()).contains("SESSION_REVOKED");
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?",
                    Integer.class, account)).isOne();
        }
    }

    @Test
    void inheritsAbsoluteDeadlineAndRefreshesAndLogsOutIndependently() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        var original = businessSession(source);
        String at = original.accessToken().getTokenValue();
        var before = verifier.verifyForAudit(at);
        remember(source);
        var deadline = Timestamp.from(clock.instant().plusSeconds(80));
        jdbc.update("UPDATE iam_refresh_session SET idle_expires_at=?,absolute_expires_at=? WHERE session_id=?",
                deadline, deadline, before.sid());
        jdbc.update("UPDATE iam_tenant SET tenant_version=2 WHERE tenant_id=?", target);
        jdbc.update("UPDATE iam_account_tenant SET membership_version=3 WHERE tenant_id=?", target);
        jdbc.update("UPDATE iam_tenant_subscription SET entitlement_version=4 WHERE tenant_id=?", target);
        var response = switchTenant(at, target);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        var body = json.readTree(response.body());
        assertThat(body.size()).isEqualTo(8);
        assertThat(body.get("tenant_fallback").booleanValue()).isFalse();
        assertThat(body.get("tenant_id").asText()).isEqualTo(target.toString());
        assertThat(body.get("token_type").asText()).isEqualTo("Bearer");
        assertThat(body.get("expires_in").asInt()).isEqualTo(80);
        var after = verifier.verify(body.get("access_token").asText(), before.audience());
        assertThat(after.actor()).isEqualTo(account);
        assertThat(after.membership()).isEqualTo(current(jdbc, account, target).id());
        assertThat(body.get("membership_id").asText()).isEqualTo(after.membership().toString());
        assertThat(body.get("membership_version").asLong()).isEqualTo(3);
        assertThat(jdbc.queryForObject("SELECT membership_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?",
                UUID.class, account, product)).isEqualTo(after.membership());
        assertThat(after.clientId()).isEqualTo(web.getClientId());
        assertThat(after.sid()).isNotEqualTo(before.sid());
        assertThat(after.tenant()).isEqualTo(target);
        assertThat(after.tenantVersion()).isEqualTo(2);
        assertThat(after.membershipVersion()).isEqualTo(3);
        assertThat(after.entitlementVersion()).isEqualTo(4);
        assertThat(recent()).isEqualTo(target);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND idle_expires_at=? AND absolute_expires_at=?
                """, Integer.class, account, deadline, deadline)).isEqualTo(2);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='SWITCH_TENANT' AND result='SUCCESS'
                """, Integer.class, account)).isOne();
        String oldAt = refresh(original.refreshToken().getTokenValue());
        String newAt = refresh(body.get("refresh_token").asText());
        assertThat(verifier.verifyForAudit(oldAt).sid()).isEqualTo(before.sid());
        assertThat(verifier.verifyForAudit(newAt).sid()).isEqualTo(after.sid());
        assertThat(bearerPost("/api/auth/logout", oldAt, "").statusCode()).isEqualTo(204);
        assertThat(get("/api/iam/me", newAt, null).statusCode()).isEqualTo(200);
        assertThat(switchTenant(oldAt, target).statusCode()).isEqualTo(401);
        assertThat(bearerPost("/api/auth/logout", newAt, "").statusCode()).isEqualTo(204);
        assertThat(get("/api/iam/me", newAt, null).statusCode()).isEqualTo(401);
        assertThat(recent()).isEqualTo(target);
    }

    @Test
    void everyTargetDenialPreservesSourceTokensAndPreference() throws Exception {
        UUID source = tenant("MEMBER", 0);
        String at = businessSession(source).accessToken().getTokenValue();
        remember(source);
        UUID target = tenant("MEMBER", 1);
        assertThat(get("/api/iam/me", at, null).body()).contains(target.toString());
        assertThat(switchTenant(at, UUID.randomUUID()).statusCode()).isEqualTo(403);
        for (String sql : new String[] {
                "UPDATE iam_account_tenant SET status='DISABLED' WHERE tenant_id=?",
                "UPDATE iam_account_tenant SET status='REMOVED',removed_at=now() WHERE tenant_id=?",
                "UPDATE iam_tenant SET status='DISABLED' WHERE tenant_id=?",
                "UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?",
                "UPDATE iam_tenant_subscription SET starts_at=starts_at+interval '1 hour' WHERE tenant_id=?",
                "UPDATE iam_tenant_subscription SET expires_at=starts_at+interval '30 seconds' WHERE tenant_id=?",
                "DELETE FROM iam_tenant_subscription WHERE tenant_id=?",
                "DELETE FROM iam_account_tenant WHERE tenant_id=?"}) {
            jdbc.update(sql, target);
            assertThat(switchTenant(at, target).statusCode()).as(sql).isEqualTo(403);
            onlySource(source);
            target = tenant("MEMBER", 1);
        }
        assertThat(get("/api/iam/me", at, null).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='SWITCH_TENANT' AND result='FAILURE'
                """, Integer.class, account)).isEqualTo(9);
    }

    @Test
    void unrelatedProductCannotGrantAccessOrOverwriteItsPreference() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        UUID other = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES (?,'other') RETURNING id",
                UUID.class, "OTHER" + phone);
        jdbc.update("UPDATE iam_tenant_subscription SET product_id=? WHERE tenant_id=?", other, target);
        insertPreference(other, source);
        String at = businessSession(source).accessToken().getTokenValue();
        assertThat(switchTenant(at, target).statusCode()).isEqualTo(403);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,?)",
                target, product, Timestamp.from(clock.instant()));
        assertThat(switchTenant(at, target).statusCode()).isEqualTo(200);
        assertThat(recent()).isEqualTo(target);
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?",
                UUID.class, account, other)).isEqualTo(source);
    }

    @Test
    void targetGuardAndStaleSourceVersionBothPreventIssuance() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        String at = businessSession(source).accessToken().getTokenValue();
        remember(source);
        String key = stateKey(jdbc, account, target);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, UUID.randomUUID());
        try {
            assertThat(switchTenant(at, target).statusCode()).isEqualTo(403);
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        }
        jdbc.update("UPDATE iam_account_tenant SET membership_version=2 WHERE tenant_id=?", source);
        assertThat(switchTenant(at, target).statusCode()).isEqualTo(401);
        onlySource(source);
    }

    @Test
    void rejectsAdminMissingBearerAndAmbiguousInputs() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        assertThat(switchTenant(independentPlatformToken(), target).statusCode()).isEqualTo(403);
        assertThat(switchTenant(null, target).statusCode()).isEqualTo(401);
        String at = businessSession(source).accessToken().getTokenValue();
        String path = "/api/auth/switch-tenant";
        String valid = json.writeValueAsString(Map.of("target_tenant_id", target));
        for (String body : new String[]{"{}", valid + valid, valid.replace("}", "," + valid.substring(1)),
                json.writeValueAsString(Map.of("target_tenant_id", target, "client_id", web.getClientId())),
                json.writeValueAsString(Map.of("target_tenant_id", "1-1-1-1-1"))}) {
            assertThat(bearerPost(path, at, body).statusCode()).isEqualTo(400);
        }
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        assertThat(switchTenant(at, target).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
    }

    @Test
    void rollsBackWhenTargetExpiresWhileWaitingToWritePreference() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        String at = businessSession(source).accessToken().getTokenValue();
        remember(source);
        var start = clock.instant();
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(start.plusSeconds(30)), target);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var response = new TransactionTemplate(manager).execute(tx -> {
                jdbc.query("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? FOR UPDATE", row -> {}, account);
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var result = worker.submit(() -> switchTenant(at, target));
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                clock.advance(Duration.ofSeconds(30));
                return result;
            });
            assertThat(response.get(15, TimeUnit.SECONDS).statusCode()).isEqualTo(403);
            onlySource(source);
        } finally {
            clock.advance(Duration.between(clock.instant(), start));
        }
    }

    @Test
    void registeredMiniSessionSharesOnlyItsProductPreferenceWithWeb() throws Exception {
        UUID source = tenant("MEMBER", 0);
        UUID target = tenant("MEMBER", 1);
        var mini = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(ClientIds.newBusinessClientId())
                .authorizationGrantType(new AuthorizationGrantType("urn:iam:wechat-mini"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).build();
        new JdbcRegisteredClientRepository(jdbc).save(mini);
        jdbc.update("""
                INSERT INTO iam_client_metadata(registered_client_id,client_type,product_id,wechat_app_id,wechat_app_secret_ciphertext,wechat_app_secret_key_version)
                VALUES (?,'WECHAT_MINI',?,?,repeat('x',40),1)
                """, mini.getId(), product, "app" + phone);
        String audience = jdbc.queryForObject("SELECT product_code FROM iam_product WHERE id=?", String.class, product);
        var original = sessions.create(new RefreshTokenStore.NewSession(UUID.randomUUID(), account, 1, source,
                current(jdbc, account, source), audience,
                mini, "WECHAT_MINI", Set.of(), "Android"), jwt -> {});
        var response = switchTenant(original.accessToken().getTokenValue(), target);
        assertThat(response.statusCode()).isEqualTo(200);
        var claims = verifier.verify(json.readTree(response.body()).get("access_token").asText(), audience);
        assertThat(claims.clientType()).isEqualTo("WECHAT_MINI");
        assertThat(claims.clientId()).isEqualTo(mini.getClientId());
        assertThat(recent()).isEqualTo(target);
        var pending = cookie(login("business", phone, password));
        assertThat(json.readTree(get("/api/iam/me", null, pending).body()).path("tenant_id").asText()).isEqualTo(target.toString());
    }
}
