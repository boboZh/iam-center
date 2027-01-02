package com.iam.admin;

import java.sql.SQLException;
import java.time.Clock;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import com.iam.common.GlobalExceptionHandler;
import com.iam.infrastructure.AuthStateCache;
import com.iam.support.ContainerIntegrationTest;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import org.apache.catalina.Globals;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentMatchers;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ResultSetExtractor;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.datasource.DataSourceUtils;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionSystemException;
import org.springframework.transaction.support.TransactionTemplate;

import static com.iam.support.Memberships.stateKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@AutoConfigureMockMvc(printOnlyOnFailure = false, print = org.springframework.boot.test.autoconfigure.web.servlet.MockMvcPrint.NONE)
@TestPropertySource(properties = {"iam.issuer=https://iam.test", "iam.legacy.product-admin-enabled=true"})
class AdminApiIT extends ContainerIntegrationTest {
    @Autowired MockMvc mvc;
    @Autowired StringRedisTemplate redis;
    @MockitoSpyBean JdbcTemplate jdbc;
    @MockitoSpyBean AdminAccess adminAccess;
    @MockitoSpyBean AuthStateCache cache;
    @MockitoSpyBean PlatformTransactionManager transactions;
    @Autowired Clock clock;
    final UUID actor = UUID.randomUUID();
    final UUID localActor = UUID.randomUUID();
    final UUID tenant = UUID.randomUUID();
    final UUID sid = UUID.randomUUID();
    final String members = "/api/admin/tenants/" + tenant + "/members";

    private UUID membership(UUID account, UUID scope) {
        return com.iam.support.Memberships.current(jdbc, account, scope).id();
    }

    private String membershipPath(UUID account, UUID scope, long version) {
        return TENANTS + "/" + scope + "/memberships/" + membership(account, scope) + "?expected_version=" + version;
    }
    RSASSASigner signer;
    String platform;
    String local;

    @BeforeEach
    void sessions() throws Exception {
        jdbc.update("""
                INSERT INTO iam_account(account_id,username,password_hash,display_name,account_type,platform_role)
                VALUES (?,?,'test','admin','PLATFORM','PLATFORM_ADMIN')
                """, actor, "platform_" + actor);
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name) VALUES (?,?,'test')",
                tenant, "t" + tenant.toString().substring(0, 8));
        var key = new RSAKeyGenerator(2048).keyID("test").generate();
        jdbc.update("UPDATE iam_jwk_key SET kid='test',public_jwk=?::jsonb WHERE status='ACTIVE'",
                key.toPublicJWK().toJSONString());
        signer = new RSASSASigner(key);
        platform = bearer(actor, sid, null);
        local = tenantAdmin(localActor, tenant);
    }

    private String bearer(UUID account, UUID session, UUID scope) throws Exception {
        Integer version = scope == null ? null : 1;
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,audience,
                  account_token_version,tenant_version,membership_version,idle_expires_at,absolute_expires_at)
                VALUES (?,?,?,?,'iam-admin-web','WEB','IAM_ADMIN',1,?,?,now()+interval '1 day',now()+interval '2 days')
                """, session, account, scope, scope == null ? null : com.iam.support.Memberships.current(jdbc, account, scope).id(),
                version, version);
        var claims = new JWTClaimsSet.Builder().issuer("https://iam.test").subject(account.toString())
                .issueTime(Date.from(clock.instant().minusSeconds(10)))
                .expirationTime(Date.from(clock.instant().plusSeconds(600)))
                .jwtID(UUID.randomUUID().toString()).claim("client_id", "iam-admin-web").claim("client_type", "WEB")
                .claim("sid", session.toString()).claim("account_token_version", 1);
        if (scope != null) {
            claims.claim("tenant_id", scope.toString()).claim("tenant_version", 1).claim("membership_version", 1);
        }
        var payload = claims.build().toJSONObject();
        payload.put("aud", List.of("IAM_ADMIN"));
        var token = new com.nimbusds.jose.JWSObject(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").build(),
                new com.nimbusds.jose.Payload(payload));
        token.sign(signer);
        return "Bearer " + token.serialize();
    }

    @Test
    void personalCannotUseLegacyManagementSessions() throws Exception {
        UUID legacy = personal();
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN' WHERE account_id=?", legacy);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN')", legacy, tenant);
        mvc.perform(get(ACCOUNTS).header("Authorization", bearer(legacy, UUID.randomUUID(), null)))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"));
        mvc.perform(get(members).header("Authorization", bearer(legacy, UUID.randomUUID(), tenant)))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"));
    }

    @Test
    void ambiguousDedicatedMembershipCannotUseOldTenantToken() throws Exception {
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN')",
                localActor, anotherTenant());
        mvc.perform(get(members).header("Authorization", local))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"));
    }

    private final String invites = "/api/admin/tenants/" + tenant + "/invitations";

    private MockHttpServletRequestBuilder invite(String phone) {
        return post(invites).header("Authorization", local).contentType("application/json")
                .content("{\"phone\":\"" + phone + "\"}");
    }

    @Test
    void invitationLifecycle() throws Exception {
        mvc.perform(get(invites).header("Authorization", platform)).andExpect(status().isForbidden());
        mvc.perform(get(invites.replace(tenant.toString(), actor.toString())).header("Authorization", local))
                .andExpect(status().isForbidden());
        mvc.perform(invite("").content("{\"phone\":\"13800001234\",\"iam_role\":\"TENANT_ADMIN\"}"))
                .andExpect(status().isBadRequest());
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        var body = mapper.readTree(mvc.perform(invite("+86 138 0000 1234"))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$.invitation.phone_masked").value("138****1234"))
                .andReturn().getResponse().getContentAsByteArray());
        var record = body.get("invitation");
        assertThat(record.size()).isEqualTo(11);
        assertThat(record.get("expires_at").asLong()-record.get("created_at").asLong()).isEqualTo(604800);
        String url = body.get("invitation_url").asText();
        assertThat(url).startsWith("https://iam.test/invite#invitation_token=");
        String digest = com.iam.common.SessionDigest.hash(url.substring(url.indexOf('=') + 1));
        assertThat(jdbc.queryForObject("SELECT token_hash FROM iam_tenant_invitation WHERE tenant_id=?",
                String.class, tenant)).isEqualTo(digest);
        String path = invites + "/" + record.get("invitation_id").asText();
        var replacement = mapper.readTree(mvc.perform(post(path + "/resend").header("Authorization", local))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray());
        assertThat(replacement.get("invitation_url").asText()).isNotEqualTo(url);
        mvc.perform(post(path + "/resend").header("Authorization", local)).andExpect(status().isConflict());
        var listing = mvc.perform(get(invites).param("status","REVOKED").header("Authorization", local))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].revoked_at").isNumber()).andReturn().getResponse().getContentAsString();
        assertThat(listing).doesNotContain("13800001234", "token", "invitation_url", digest);
        String revoke = invites + "/" + replacement.at("/invitation/invitation_id").asText() + "/revoke";
        mvc.perform(post(revoke).header("Authorization", local)).andExpect(status().isNoContent());
        mvc.perform(post(revoke).header("Authorization", local)).andExpect(status().isConflict());
        mvc.perform(get(invites).param("page","3").param("size","1").header("Authorization", local))
                .andExpect(jsonPath("$.total").value(2)).andExpect(jsonPath("$.items").isEmpty());
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone='13800001234'")).isEmpty();
    }

    @Test
    void invitationUniquenessAndAudit() throws Exception {
        var parallel = CompletableFuture.supplyAsync(() -> {
            try {
                return mvc.perform(invite("+86 138 0000 1245")).andReturn().getResponse().getStatus();
            } catch (Exception err) {
                throw new AssertionError(err);
            }
        });
        int other = mvc.perform(invite("13800001245")).andReturn().getResponse().getStatus();
        assertThat(List.of(other, parallel.get(10, TimeUnit.SECONDS))).containsExactlyInAnyOrder(200,409);
        var id = jdbc.queryForObject("""
                UPDATE iam_tenant_invitation SET created_at=now()-interval '8 days', expires_at=now()-interval '1 day'
                WHERE tenant_id=? RETURNING invitation_id
                """, UUID.class, tenant);
        mvc.perform(get(invites).header("Authorization", local).param("status","EXPIRED"))
                .andExpect(jsonPath("$.items[0].status").value("EXPIRED")).andExpect(jsonPath("$.total").value(1));
        mvc.perform(post(invites + "/" + id + "/revoke").header("Authorization", local)).andExpect(status().isConflict());
        mvc.perform(invite("13800001245")).andExpect(status().isOk());
        assertThat(jdbc.queryForList("SELECT status FROM iam_tenant_invitation WHERE tenant_id=?", String.class, tenant))
                .containsExactlyInAnyOrder("PENDING","EXPIRED");
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=? AND action='INVITATION_CREATE'",
                String.class, localActor)).containsExactlyInAnyOrder("SUCCESS","FAILURE","SUCCESS");
        assertThat(jdbc.queryForList("SELECT target,summary FROM iam_audit_log WHERE actor_id=?", localActor).toString())
                .doesNotContain("13800001245","invitation_token");
        for (int i=0; i<26; i++) mvc.perform(invite("13800001245")).andExpect(status().isConflict());
        mvc.perform(invite("13800001245")).andExpect(status().isTooManyRequests());
    }

    @Test
    void scopeAndLiveState() throws Exception {
        mvc.perform(get(members).header("Authorization", platform)).andExpect(status().isForbidden());
        mvc.perform(get(members.replace(tenant.toString(), actor.toString())).header("Authorization", local))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/accounts").header("Authorization", local)).andExpect(status().isForbidden());
        mvc.perform(put("/api/admin/accounts/" + actor + "/platform-role").header("Authorization", platform))
                .andExpect(status().isNotFound());
        jdbc.update("UPDATE iam_account_tenant SET iam_role='MEMBER' WHERE account_id=?", localActor);
        mvc.perform(get(members).header("Authorization", local)).andExpect(status().isForbidden());
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN',membership_version=2 WHERE account_id=?", localActor);
        denied("MEMBERSHIP_VERSION_MISMATCH");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE account_id=?", localActor);
        denied("MEMBERSHIP_REVOKED");
        jdbc.update("UPDATE iam_tenant SET tenant_version=2 WHERE tenant_id=?", tenant);
        denied("TENANT_VERSION_MISMATCH");
        jdbc.update("UPDATE iam_tenant SET status='DISABLED' WHERE tenant_id=?", tenant);
        denied("TENANT_DISABLED");
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                stateKey(jdbc, localActor, tenant), UUID.randomUUID());
        mvc.perform(get(members).header("Authorization", local)).andExpect(status().isServiceUnavailable());
        jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", actor);
        mvc.perform(get("/api/admin/accounts").header("Authorization", platform))
                .andExpect(jsonPath("$.code").value("ACCOUNT_VERSION_MISMATCH"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id IN (?,?) AND result='FAILURE'",
                Integer.class, actor, localActor)).isEqualTo(11);
    }

    private void denied(String code) throws Exception {
        mvc.perform(get(members).header("Authorization", local)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(code));
    }

    static final String TENANTS = "/api/admin/tenants";
    static final String CHECK = "/api/admin/tenant-code-availability";

    private static final String ACCOUNTS = "/api/admin/accounts";

    private UUID dedicatedTarget() {
        return jdbc.queryForObject("""
                INSERT INTO iam_account(username,password_hash,display_name,account_type)
                VALUES (gen_random_uuid()::text,'unchanged','target','TENANT_ADMIN') RETURNING account_id
                """, UUID.class);
    }

    private UUID personal() {
        return jdbc.queryForObject("""
                INSERT INTO iam_account(phone,display_name,password_hash,account_type)
                VALUES (?,'target','unchanged','PERSONAL') RETURNING account_id
                """, UUID.class, "1" + String.format("%010d", Integer.toUnsignedLong(UUID.randomUUID().hashCode())));
    }

    // 让另一个连接在入口鉴权完成后提交撤权，不依赖 sleep 或线程调度顺序。
    private void afterAuthorization(Runnable revoke) {
        doAnswer(call -> {
            call.callRealMethod();
            CompletableFuture.runAsync(revoke).get(10, TimeUnit.SECONDS);
            return null;
        }).when(adminAccess).authorize(any(), any(), isNull());
    }

    private void revokeSession() {
        assertThat(jdbc.update("""
                UPDATE iam_refresh_session SET status='REVOKED',revoked_at=now()
                WHERE session_id=? AND status='ACTIVE'
                """, sid)).isOne();
    }

    @Test
    void platformAdminCannotChangeOwnStatus() throws Exception {
        for (String value : List.of("ACTIVE", "DISABLED")) {
            mvc.perform(put(ACCOUNTS + "/" + actor + "/status").header("Authorization", platform)
                    .contentType("application/json").content("{\"status\":\"" + value + "\"}"))
                    .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"));
        }
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND account_token_version=1 FROM iam_account WHERE account_id=?
                """, Boolean.class, actor)).isTrue();
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=? AND action='ACCOUNT_STATUS'",
                String.class, actor)).containsExactly("FAILURE", "FAILURE");
    }

    @Test
    void platformCannotCreatePersonalAccountsEvenAsSuperAdmin() throws Exception {
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_SUPER_ADMIN' WHERE account_id=?", actor);
        mvc.perform(post(ACCOUNTS).header("Authorization", platform).contentType("application/json")
                .content("{\"phone\":\"13811115555\"}")).andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.initial_password").doesNotExist());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE phone='13811115555'", Integer.class))
                .isZero();
    }

    @Test
    void changedVersionCannotRenameAfterAuthorization() throws Exception {
        UUID id = personal();
        afterAuthorization(() -> jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", actor));
        mvc.perform(patch(ACCOUNTS + "/" + id).header("Authorization", platform).contentType("application/json")
                .content("{\"display_name\":\"new\"}")).andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("SELECT display_name FROM iam_account WHERE account_id=?", String.class, id))
                .isEqualTo("target");
    }

    @Test
    void revokedSessionCannotUnbindAfterAuthorization() throws Exception {
        UUID id = personal();
        UUID binding = jdbc.queryForObject("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI','wx-test','kept') RETURNING id
                """, UUID.class, id);
        afterAuthorization(this::revokeSession);
        mvc.perform(delete(ACCOUNTS + "/" + id + "/identities/" + binding).header("Authorization", platform))
                .andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("SELECT account_id FROM iam_external_identity WHERE id=?", UUID.class, binding))
                .isEqualTo(id);
    }

    @Test
    void disabledOperatorCannotEnableTargetBeforeProtection() throws Exception {
        UUID id = personal();
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", id);
        afterAuthorization(() -> jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", actor));
        mvc.perform(put(ACCOUNTS + "/" + id + "/status").header("Authorization", platform)
                .contentType("application/json").content("{\"status\":\"ACTIVE\"}")).andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("SELECT status FROM iam_account WHERE account_id=?", String.class, id))
                .isEqualTo("DISABLED");
        verify(cache, never()).block(eq("iam:account:ver:" + id), any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"status", "reset-password"})
    void revocationAfterProtectionRejectsMutationAndReleasesGuard(String operation) throws Exception {
        UUID id = dedicatedTarget();
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_SUPER_ADMIN' WHERE account_id=?", actor);
        String key = "iam:account:ver:" + id;
        doAnswer(call -> {
            Object blocked = call.callRealMethod();
            assertThat(blocked).isEqualTo(true);
            CompletableFuture.runAsync(this::revokeSession).get(10, TimeUnit.SECONDS);
            return blocked;
        }).when(cache).block(eq(key), any());
        String path = ACCOUNTS + "/" + id + "/" + operation;
        var request = switch (operation) {
            case "status" -> put(path).contentType("application/json").content("{\"status\":\"DISABLED\"}");
            default -> post(path);
        };
        mvc.perform(request.header("Authorization", platform)
                        .accept("application/json;charset=ISO-8859-1", "application/json;q=0.9"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"))
                .andExpect(jsonPath("$.initial_password").doesNotExist());
        verify(cache).block(eq(key), any());
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND account_token_version=1 AND password_hash='unchanged' AND platform_role IS NULL
                FROM iam_account WHERE account_id=?
                """, Boolean.class, id)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?", Integer.class, key))
                .isZero();
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=?", String.class, actor))
                .containsExactly("FAILURE");
    }

    @ParameterizedTest
    @ValueSource(strings = {"timeout", "resource", "disconnect"})
    void authorizationOutageSurvivesRollbackFailure(String mode) throws Exception {
        boolean disconnect = mode.equals("disconnect");
        doAnswer(call -> {
            if (mode.equals("timeout")) {
                throw new QueryTimeoutException("test timeout");
            }
            if (!disconnect) {
                throw new DataAccessResourceFailureException("test-only query failure");
            }
            // 只关闭本次 Testcontainers 事务的底层连接，使真实查询和随后的回滚均失败。
            var connection = DataSourceUtils.getConnection(jdbc.getDataSource());
            connection.unwrap(org.postgresql.jdbc.PgConnection.class).close();
            return call.callRealMethod();
        }).when(jdbc).query(contains("WHERE account_id=? FOR SHARE"), any(RowCallbackHandler.class), eq(actor));
        var result = mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json")
                        .accept(mode.equals("timeout") ? "application/json"
                                : "application/json;charset=ISO-8859-1, application/json;q=0.9")
                        .content("{\"tenant_code\":\"authoffline\",\"tenant_name\":\"测试\"}"))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"))
                .andExpect(jsonPath("$.request_id").isString()).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();
        if (disconnect) {
            assertThat(result.getResolvedException()).isInstanceOf(TransactionSystemException.class);
            var failure = (TransactionSystemException) result.getResolvedException();
            assertThat(failure.getApplicationException()).isNotNull();
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant WHERE tenant_code='authoffline'",
                Integer.class)).isZero();
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=? AND action='TENANT_CREATE'",
                String.class, actor)).containsExactly("FAILURE");
    }

    @Test
    void failedTransactionStartDoesNotRenameAccount() throws Exception {
        UUID target = personal();
        doThrow(new CannotCreateTransactionException("test unavailable")).doCallRealMethod()
                .when(transactions).getTransaction(argThat(def -> def != null &&
                        def.getPropagationBehavior() == org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRED));
        mvc.perform(patch(ACCOUNTS + "/" + target).header("Authorization", platform).contentType("application/json")
                        .content("{\"display_name\":\"changed\"}"))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"));
        assertThat(jdbc.queryForObject("SELECT display_name FROM iam_account WHERE account_id=?", String.class, target))
                .isEqualTo("target");
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void unknownCommitOutcomeDoesNotAdvertiseAuthorizationRetry(boolean translated) throws Exception {
        // 模拟已提交但连接未能返回确认。独立审计仍能正常提交。
        doAnswer(call -> {
            call.callRealMethod();
            var disconnect = new SQLException("connection lost", "08006");
            if (translated) {
                throw new DataAccessResourceFailureException("commit outcome unknown", disconnect);
            }
            throw new TransactionSystemException("commit outcome unknown", disconnect);
        }).doCallRealMethod().when(transactions).commit(argThat(status -> status.isNewTransaction()));
        mvc.perform(patch(TENANTS + "/" + tenant).header("Authorization", platform).contentType("application/json")
                        .content("{\"tenant_name\":\"committed\"}"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(header().doesNotExist("Retry-After"))
                .andExpect(jsonPath("$.message").value("操作结果未确认，请先核实状态"));
        assertThat(jdbc.queryForObject("SELECT tenant_name FROM iam_tenant WHERE tenant_id=?", String.class, tenant))
                .isEqualTo("committed");
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=? AND action='TENANT_RENAME'",
                String.class, actor)).containsExactly("FAILURE");
    }

    @Test
    void mixedAcceptKeepsFilterRejectionsAsJson() throws Exception {
        String latin = "application/json;charset=ISO-8859-1";
        String fallback = "application/json;q=0.9";
        mvc.perform(get(TENANTS).accept(latin, fallback))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        mvc.perform(get(TENANTS).header("Authorization", local).accept(latin, fallback))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"));
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                "iam:account:ver:" + actor, UUID.randomUUID());
        try {
            mvc.perform(get(TENANTS).header("Authorization", platform).accept(latin, fallback))
                    .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"))
                    .andExpect(jsonPath("$.request_id").isString());
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", "iam:account:ver:" + actor);
        }
    }

    @Test
    void authorizationLockTimeoutIsUnavailable(@Autowired TransactionTemplate transaction) throws Exception {
        var locked = new CompletableFuture<Void>();
        var release = new CompletableFuture<Void>();
        var holder = CompletableFuture.runAsync(() -> transaction.executeWithoutResult(tx -> {
            jdbc.queryForObject("SELECT account_id FROM iam_account WHERE account_id=? FOR UPDATE", UUID.class, actor);
            locked.complete(null);
            release.orTimeout(15, TimeUnit.SECONDS).join();
        }));
        try {
            locked.get(10, TimeUnit.SECONDS);
            doAnswer(call -> {
                jdbc.execute("SET LOCAL lock_timeout = '150ms'");
                return call.callRealMethod();
            }).when(jdbc).query(contains("WHERE account_id=? FOR SHARE"), any(RowCallbackHandler.class), eq(actor));
            mvc.perform(patch(TENANTS + "/" + tenant).header("Authorization", platform).contentType("application/json")
                            .content("{\"tenant_name\":\"blocked\"}"))
                    .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"));
        } finally {
            release.complete(null);
            holder.get(10, TimeUnit.SECONDS);
        }
        assertThat(jdbc.queryForObject("SELECT tenant_name FROM iam_tenant WHERE tenant_id=?", String.class, tenant))
                .isEqualTo("test");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void unreadableTargetProtectionStopsAccountWrite(boolean guarded) throws Exception {
        UUID id = personal();
        String path = ACCOUNTS + "/" + id;
        var timeout = new QueryTimeoutException("target protection query timeout");
        if (guarded) {
            doThrow(timeout).when(jdbc).query(contains("SELECT status, platform_role, account_type, account_token_version"),
                    ArgumentMatchers.<RowMapper<Object>>any(), eq(id));
        } else {
            doThrow(timeout).when(jdbc).query(contains("SELECT platform_role FROM iam_account WHERE account_id=? FOR UPDATE"),
                    ArgumentMatchers.<ResultSetExtractor<String>>any(), eq(id));
        }
        var request = guarded ? put(path + "/status").content("{\"status\":\"DISABLED\"}")
                : patch(path).content("{\"display_name\":\"forbidden\"}");
        mvc.perform(request.contentType("application/json").header("Authorization", platform))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"));
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND display_name='target' AND account_token_version=1 FROM iam_account WHERE account_id=?
                """, Boolean.class, id)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                Integer.class, "iam:account:ver:" + id)).isZero();
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=?", String.class, actor))
                .containsExactly("FAILURE");
    }

    @ParameterizedTest
    @ValueSource(strings = {"timeout", "disconnect"})
    void unreadableResetTargetTypeIsAnAuthorizationFailure(String mode) throws Exception {
        UUID id = dedicatedTarget();
        var failure = mode.equals("timeout") ? new QueryTimeoutException("target type timeout")
                : new DataAccessResourceFailureException("target type unavailable");
        doThrow(failure).when(jdbc).query(eq("SELECT account_type FROM iam_account WHERE account_id=?"),
                ArgumentMatchers.<RowMapper<Object>>any(), eq(id));

        mvc.perform(post(ACCOUNTS + "/" + id + "/reset-password").header("Authorization", platform))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"))
                .andExpect(jsonPath("$.request_id").isString())
                .andExpect(jsonPath("$.initial_password").doesNotExist())
                .andExpect(header().string("Cache-Control", "no-store"));
        assertThat(jdbc.queryForObject("""
                SELECT password_hash='unchanged' AND account_token_version=1 AND NOT must_change_password
                FROM iam_account WHERE account_id=?
                """, Boolean.class, id)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                Integer.class, "iam:account:ver:" + id)).isZero();
        assertThat(jdbc.queryForList("""
                SELECT result FROM iam_audit_log WHERE actor_id=? AND action='ACCOUNT_RESET_PASSWORD' AND target=?
                """, String.class, actor, id.toString())).containsExactly("FAILURE");
    }

    @Test
    void ordinaryWriteTimeoutIsNotAnAuthorizationFailure() throws Exception {
        UUID id = personal();
        doThrow(new QueryTimeoutException("write timeout")).when(jdbc)
                .update(startsWith("UPDATE iam_account SET display_name="), eq("new"), eq(id));
        mvc.perform(patch(ACCOUNTS + "/" + id).header("Authorization", platform)
                        .contentType("application/json").content("{\"display_name\":\"new\"}"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(header().doesNotExist("Retry-After"));
        assertThat(jdbc.queryForObject("SELECT display_name FROM iam_account WHERE account_id=?", String.class, id))
                .isEqualTo("target");
    }

    @Test
    void accountNamesMustRoundTripThroughUtf8() throws Exception {
        String base = "/api/admin/accounts";
        String invalid = "{\"display_name\":\"甲\\uD800\"}";
        mvc.perform(patch(base + "/" + actor).header("Authorization", platform).contentType("application/json")
                .content(invalid)).andExpect(status().isBadRequest());
        mvc.perform(patch(base + "/" + actor).header("Authorization", platform).contentType("application/json")
                .content("{\"display_name\":\"甲\\uD840\\uDC00\"}")).andExpect(status().isNoContent());
        assertThat(jdbc.queryForObject("SELECT display_name FROM iam_account WHERE account_id=?", String.class, actor))
                .isEqualTo("甲𠀀");
    }

    private void assertLimited(MockHttpServletRequestBuilder request,
                               String action, UUID target, UUID expectedTenant, int seconds) throws Exception {
        var result = mvc.perform(request).andExpect(status().isTooManyRequests())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value("RATE_LIMITED"))
                .andExpect(jsonPath("$.initial_password").doesNotExist())
                .andExpect(jsonPath("$.request_id").isNotEmpty()).andReturn();
        assertThat(Integer.parseInt(result.getResponse().getHeader("Retry-After"))).isBetween(1, seconds);
        String requestId = GlobalExceptionHandler.requestId(result.getRequest()).toString();
        assertThat(result.getResponse().getContentAsString()).contains(requestId);
        assertThat(jdbc.queryForMap("SELECT * FROM iam_audit_log WHERE request_id=?", requestId))
                .containsEntry("result", "FAILURE").containsEntry("summary", "RATE_LIMITED")
                .containsEntry("actor_id", "MEMBER_REMOVE".equals(action) ? localActor : actor).containsEntry("action", action)
                .containsEntry("target", target.toString()).containsEntry("tenant_id", expectedTenant);
    }

    @Test
    void resetQuotaIncludesRejectedBodiesAndResponseNegotiation() throws Exception {
        UUID target = personal();
        String path = ACCOUNTS + "/" + target + "/reset-password";
        mvc.perform(post(ACCOUNTS + "/invalid/reset-password").header("Authorization", platform))
                .andExpect(status().isBadRequest());
        assertThat(redis.hasKey("iam:limit:reset:target:invalid")).isFalse();
        for (int i = 0; i < 2; i++) {
            mvc.perform(post(path).header("Authorization", platform).contentType("application/json").content("{"))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(post(path).header("Authorization", platform).accept("text/plain"))
                .andExpect(status().isNotAcceptable());
        assertThat(redis.opsForValue().get("iam:limit:reset:actor:" + actor)).isEqualTo("4");
        assertThat(redis.opsForValue().get("iam:limit:reset:target:" + target)).isEqualTo("3");
        for (int i = 0; i < 3; i++) {
            assertLimited(post(path).header("Authorization", platform), "ACCOUNT_RESET_PASSWORD", target, null, 900);
        }
        assertThat(redis.hasKey("iam:alert:ACCOUNT_RESET_PASSWORD:" + actor + ":REPEATED_429:sent")).isTrue();
        assertThat(jdbc.queryForObject("SELECT password_hash FROM iam_account WHERE account_id=?",
                String.class, target)).isEqualTo("unchanged");
    }

    @Test
    void passwordResetCountsAuthenticatedAttemptsAndAlertsOnDistinctSuccesses() throws Exception {
        UUID first = dedicatedTarget();
        String path = ACCOUNTS + "/" + first + "/reset-password";
        String actorKey = "iam:limit:reset:actor:" + actor;
        String alert = "iam:alert:ACCOUNT_RESET_PASSWORD:" + actor + ":SUCCESS_THRESHOLD:sent";
        mvc.perform(post(path).header("Authorization", local)).andExpect(status().isForbidden());
        assertThat(redis.hasKey(actorKey)).isFalse();
        for (int i = 0; i < 3; i++) {
            mvc.perform(post(path).header("Authorization", platform)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.initial_password").isNotEmpty());
        }
        assertLimited(post(path).header("Authorization", platform), "ACCOUNT_RESET_PASSWORD", first, null, 900);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, first)).isEqualTo(4);
        assertThat(redis.opsForValue().get(actorKey)).isEqualTo("4");
        for (int i = 0; i < 4; i++) {
            assertThat(redis.hasKey(alert)).isFalse();
            mvc.perform(post(ACCOUNTS + "/" + dedicatedTarget() + "/reset-password").header("Authorization", platform))
                    .andExpect(status().isOk());
        }
        assertThat(redis.hasKey(alert)).isTrue();
        for (int i = 0; i < 2; i++) {
            mvc.perform(post(ACCOUNTS + "/" + actor + "/reset-password").header("Authorization", platform))
                    .andExpect(status().isForbidden());
        }
        UUID fresh = dedicatedTarget();
        assertLimited(post(ACCOUNTS + "/" + fresh + "/reset-password").header("Authorization", platform),
                "ACCOUNT_RESET_PASSWORD", fresh, null, 900);
        assertThat(jdbc.queryForObject("SELECT password_hash FROM iam_account WHERE account_id=?",
                String.class, fresh)).isEqualTo("unchanged");
        assertThat(redis.hasKey("iam:account:ver:" + fresh)).isFalse();
    }

    @Test
    void passwordResetCounterFailurePrecedesAnyCredentialChange() throws Exception {
        UUID target = personal();
        redis.opsForValue().set("iam:limit:reset:actor:" + actor, "broken");
        mvc.perform(post(ACCOUNTS + "/" + target + "/reset-password").header("Authorization", platform))
                .andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"))
                .andExpect(jsonPath("$.initial_password").doesNotExist());
        assertThat(redis.hasKey("iam:limit:reset:target:" + target)).isFalse();
        assertThat(jdbc.queryForObject("""
                SELECT password_hash='unchanged' AND account_token_version=1 FROM iam_account WHERE account_id=?
                """, Boolean.class, target)).isTrue();
        assertThat(jdbc.queryForObject("SELECT summary FROM iam_audit_log WHERE actor_id=?", String.class, actor))
                .isEqualTo("AUTH_STATE_UNAVAILABLE");
    }

    @Test
    void incompatibleAcceptCannotConsumeCredentials() throws Exception {
        String base = "/api/admin/accounts";
        UUID target = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                VALUES ('13811113333','unchanged','target','PERSONAL') RETURNING account_id
                """, UUID.class);
        mvc.perform(post(base + "/" + target + "/reset-password").header("Authorization", platform)
                .accept("text/plain")).andExpect(status().isNotAcceptable());
        assertThat(jdbc.queryForObject("""
                SELECT password_hash='unchanged' AND account_token_version=1 FROM iam_account WHERE account_id=?
                """, Boolean.class, target)).isTrue();
        String query = "SELECT client_secret FROM oauth2_registered_client WHERE client_id='iam-admin-web'";
        String original = jdbc.queryForObject(query, String.class);
        mvc.perform(post("/api/admin/clients/iam-admin-web/rotate-secret").header("Authorization", platform)
                .accept("text/plain")).andExpect(status().isNotAcceptable());
        assertThat(original.equals(jdbc.queryForObject(query, String.class))).isTrue();
        mvc.perform(post(TENANTS).header("Authorization", platform).accept("text/plain")
                .contentType("application/json").content("{\"tenant_code\":\"notcreated\",\"tenant_name\":\"测试\"}"))
                .andExpect(status().isNotAcceptable());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant WHERE tenant_code='notcreated'", Integer.class))
                .isZero();
    }

    @Test
    void equivalentUtf8NamesAreAccepted() throws Exception {
        for (String charset : List.of("\"UTF-8\"", "UTF8", "utf-8")) {
            mvc.perform(get("/api/admin/accounts").header("Authorization", platform)
                            .accept("application/json;charset=" + charset))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.items").isArray());
        }
    }

    @Test
    void unacceptableAccountListIsOnlyAuditedAsFailure() throws Exception {
        mvc.perform(get("/api/admin/accounts").header("Authorization", platform).accept("text/plain"))
                .andExpect(status().isNotAcceptable());
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=? AND action='ACCOUNT_LIST'",
                String.class, actor)).containsExactly("FAILURE");
    }

    @Test
    void unsupportedResponseCharsetCannotConsumeCredentials() throws Exception {
        String query = "SELECT client_secret FROM oauth2_registered_client WHERE client_id='iam-admin-web'";
        String original = jdbc.queryForObject(query, String.class);
        String path = "/api/admin/clients/iam-admin-web/rotate-secret";
        String unsupported = "application/json;charset=ISO-8859-1";
        var response = mvc.perform(post(path).header("Authorization", platform).accept(unsupported))
                .andReturn().getResponse();
        assertThat(original.equals(jdbc.queryForObject(query, String.class))).isTrue();
        assertThat(response.getStatus()).isEqualTo(406);
        mvc.perform(post(path).header("Authorization", platform).accept(unsupported, "application/json;q=0.9"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.client_secret").isNotEmpty());
        assertThat(original.equals(jdbc.queryForObject(query, String.class))).isFalse();
    }

    @Test
    void registrationRejectsTrailingContentBeforeWriting() throws Exception {
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('STRICT','文档') RETURNING id
                """, UUID.class);
        String body = """
                {"client_name":"strict-web","product_id":"%s","client_type":"WEB",
                 "redirect_uris":["https://example.org/callback"]}
                """.formatted(product);
        for (String suffix : List.of("{\"client_id\":null}", "garbage")) {
            mvc.perform(post("/api/admin/clients").header("Authorization", platform).contentType("application/json")
                    .content(body + suffix)).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_client_metadata WHERE product_id=?", Integer.class, product))
                .isZero();
    }

    @Test
    void duplicateExpiryCannotCreatePermanentSubscription() throws Exception {
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('EXPIRY','截止') RETURNING id
                """, UUID.class);
        mvc.perform(put(TENANTS + "/" + tenant + "/subscriptions/" + product).header("Authorization", platform)
                .contentType("application/json").content("""
                        {"status":"ACTIVE","starts_at":100,"expires_at":50,"expires_at":null,"expected_version":0}
                        """)).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant_subscription WHERE product_id=?",
                Integer.class, product)).isZero();
    }

    @Test
    void rejectedActionsHaveSafeTargets() throws Exception {
        String base = "/api/admin/accounts/";
        mvc.perform(post(base + actor + "/reset-password").header("Authorization", local))
                .andExpect(status().isForbidden());
        mvc.perform(delete(TENANTS + "/" + actor + "/memberships/" + actor + "?expected_version=1").header("Authorization", local))
                .andExpect(status().isForbidden());
        mvc.perform(post(base + "untrusted-value/reset-password").header("Authorization", local))
                .andExpect(status().isForbidden());
        assertThat(jdbc.queryForList("""
                SELECT action || ':' || target FROM iam_audit_log WHERE actor_id=? AND result='FAILURE'
                """, String.class, localActor)).containsExactlyInAnyOrder("ACCOUNT_RESET_PASSWORD:" + actor,
                        "MEMBER_REMOVE:" + actor, "ACCOUNT_RESET_PASSWORD:iam_account");
        assertThat(jdbc.queryForObject("""
                SELECT tenant_id FROM iam_audit_log WHERE actor_id=? AND action='MEMBER_REMOVE'
                """, UUID.class, localActor)).isEqualTo(actor);
    }

    @Test
    void auditPagingCanAdvancePastItsOwnReadEvents() throws Exception {
        String path = "/api/admin/audit-logs";
        jdbc.update("""
                INSERT INTO iam_audit_log(request_id,actor_id,action,target,result,created_at)
                VALUES (?,?,'FIRST','test','SUCCESS',now()-interval '2 days'),
                       (?,?,'SECOND','test','SUCCESS',now()-interval '1 day')
                """, UUID.randomUUID().toString(), actor, UUID.randomUUID().toString(), actor);
        for (int page = 1; page <= 2; page++) {
            mvc.perform(get(path).header("Authorization", platform).param("size", "1").param("page", "" + page))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.items[0].action").value(page == 1 ? "FIRST" : "SECOND"));
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='AUDIT_LIST'",
                Integer.class, actor)).isEqualTo(2);
    }

    @Test
    void creationAuditIdentifiesCommittedResources() throws Exception {
        mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json")
                .content("{\"tenant_code\":\"auditnew\",\"tenant_name\":\"审计\"}")).andExpect(status().isOk());
        UUID created = jdbc.queryForObject("SELECT tenant_id FROM iam_tenant WHERE tenant_code='auditnew'", UUID.class);
        mvc.perform(get("/api/admin/audit-logs").header("Authorization", platform)
                        .param("tenant_id", created.toString()).param("action", "TENANT_CREATE"))
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].target").value(created.toString()));
        mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json")
                .content("{\"tenant_code\":\"auditnew\",\"tenant_name\":\"重复\"}")).andExpect(status().isConflict());
        assertThat(jdbc.queryForObject("""
                SELECT summary FROM iam_audit_log WHERE actor_id=? AND action='TENANT_CREATE' AND result='FAILURE'
                """, String.class, actor)).isEqualTo("RESOURCE_CONFLICT");
    }

    @Test
    void tenantCreationAndPreview() throws Exception {
        String body = """
                {"tenant_code":" ShJD ","tenant_name":"示例"}
                """;
        mvc.perform(get(CHECK).param("tenant_code", " ShJD ").header("Authorization", platform))
                .andExpect(status().isOk()).andExpect(jsonPath("$.tenant_code").value("shjd"))
                .andExpect(jsonPath("$.username").value("shjd_admin")).andExpect(jsonPath("$.available").value(true));
        mvc.perform(post(TENANTS).header("Authorization", local).contentType("application/json").content(body))
                .andExpect(status().isForbidden());
        mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json").content(body))
                .andExpect(status().isOk()).andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
                .andExpect(jsonPath("$.tenant.tenant_code").value("shjd")).andExpect(jsonPath("$.account_id").isString())
                .andExpect(jsonPath("$.username").value("shjd_admin")).andExpect(jsonPath("$.initial_password").isNotEmpty());
        mvc.perform(get(CHECK).param("tenant_code", "shjd").header("Authorization", platform))
                .andExpect(status().isOk()).andExpect(jsonPath("$.available").value(false));
        mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json").content(body))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("RESOURCE_CONFLICT"))
                .andExpect(jsonPath("$.initial_password").doesNotExist());
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant JOIN iam_account_tenant USING(tenant_id) JOIN iam_account USING(account_id)
                WHERE tenant_code='shjd' AND username='shjd_admin' AND must_change_password AND iam_role='TENANT_ADMIN'
                """, Integer.class)).isOne();
        mvc.perform(get(CHECK).header("Authorization", platform)).andExpect(status().isBadRequest());
        for (String code : List.of("admin", "1a", "a", "系统")) {
            mvc.perform(get(CHECK).param("tenant_code", code).header("Authorization", platform))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
            mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json")
                    .content(body.replace(" ShJD ", code))).andExpect(status().isBadRequest());
        }
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_AUDITOR' WHERE account_id=?", actor);
        mvc.perform(get(CHECK).param("tenant_code", "shjd").header("Authorization", platform))
                .andExpect(status().isForbidden());
    }

    @Test
    void tenantMaintenance() throws Exception {
        String path = TENANTS + "/" + tenant;
        mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                .content("{\"tenant_code\":\"test\",\"tenant_name\":\"changed\"}")).andExpect(status().isBadRequest());
        mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                .content("{\"tenant_name\":\"changed\"}")).andExpect(status().isNoContent());
        mvc.perform(get(TENANTS).header("Authorization", platform).param("keyword", "CHANGED"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items[0].tenant_id").value(tenant.toString()));
        mvc.perform(get(TENANTS).header("Authorization", platform).param("keyword", "changed").param("page", "2"))
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items").isEmpty());
        mvc.perform(get(TENANTS).header("Authorization", platform).param("size", "101"))
                .andExpect(status().isBadRequest());
        String sql = "SELECT tenant_version FROM iam_tenant WHERE tenant_id=?";
        assertThat(jdbc.queryForObject(sql, Long.class, tenant)).isOne();
        for (String status : List.of("DISABLED", "DISABLED", "ACTIVE")) {
            mvc.perform(put(path + "/status").header("Authorization", platform).contentType("application/json")
                    .content("{\"status\":\"" + status + "\"}")).andExpect(status().isNoContent());
        }
        assertThat(jdbc.queryForObject(sql, Long.class, tenant)).isEqualTo(3);
        denied("TENANT_VERSION_MISMATCH");
    }

    @Test
    void accountsAndCredentials() throws Exception {
        String base = "/api/admin/accounts";
        UUID target = personal();
        String path = base + "/" + target;
        mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                .content("{\"display_name\":\"目标\"}")).andExpect(status().isNoContent());
        mvc.perform(get(base).param("keyword", "目标").header("Authorization", platform))
                .andExpect(jsonPath("$.items[0].account_id").value(target.toString()))
                .andExpect(jsonPath("$.items[0].initial_password").doesNotExist())
                .andExpect(jsonPath("$.items[0].password_set").doesNotExist())
                .andExpect(jsonPath("$.items[0].password_hash").doesNotExist());
        UUID binding = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO iam_external_identity(id,account_id,provider,app_id,openid)
                VALUES (?,?,'WECHAT_MINI','wxapp','private')
                """, binding, target);
        mvc.perform(get(path + "/identities").header("Authorization", platform))
                .andExpect(jsonPath("$[0].app_id").value("wxapp")).andExpect(jsonPath("$[0].openid").doesNotExist());
        mvc.perform(delete(path + "/identities/" + binding).header("Authorization", platform))
                .andExpect(status().isNoContent());
        mvc.perform(post(path + "/reset-password").header("Authorization", local)).andExpect(status().isForbidden());
        mvc.perform(post(path + "/reset-password").header("Authorization", platform))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"))
                .andExpect(jsonPath("$.initial_password").doesNotExist());
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_SUPER_ADMIN' WHERE account_id=?", actor);
        mvc.perform(post(base + "/" + actor + "/reset-password").header("Authorization", platform))
                .andExpect(status().isForbidden());
        mvc.perform(put(path + "/platform-role").header("Authorization", platform).contentType("application/json")
                .content("{\"platform_role\":\"PLATFORM_ADMIN\"}")).andExpect(status().isNotFound());
        assertThat(jdbc.queryForObject("SELECT platform_role FROM iam_account WHERE account_id=?", String.class, target)).isNull();
        mvc.perform(put(path + "/status").header("Authorization", platform).contentType("application/json")
                .content("{\"status\":\"DISABLED\"}")).andExpect(status().isNoContent());
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, target)).isEqualTo(2);
    }

    private String tenantAdmin(UUID account, UUID scope) throws Exception {
        jdbc.update("""
                INSERT INTO iam_account(account_id,username,password_hash,display_name,account_type)
                VALUES (?,?,'test','local','TENANT_ADMIN')
                """, account, "local_" + account);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN')",
                account, scope);
        return bearer(account, UUID.randomUUID(), scope);
    }

    private UUID anotherTenant() {
        return jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?,'other') RETURNING tenant_id",
                UUID.class, "t" + UUID.randomUUID().toString().substring(0, 8));
    }

    @Test
    void removalQuotaIsPerTenantAndActorWhileAlertCombinesSuccessfulRemovals() throws Exception {
        String otherAdmin = tenantAdmin(UUID.randomUUID(), tenant);
        String alert = "iam:alert:MEMBER_REMOVE:" + tenant + ":SUCCESS_THRESHOLD:sent";
        UUID last = personal();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", last, tenant);
        String path = membershipPath(last, tenant, 1);
        mvc.perform(delete(path).header("Authorization", platform)).andExpect(status().isForbidden());
        for (int i = 0; i < 19; i++) {
            UUID target = personal();
            jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", target, tenant);
            mvc.perform(delete(membershipPath(target, tenant, 1)).header("Authorization", i < 10 ? local : otherAdmin))
                    .andExpect(status().isNoContent());
        }
        assertLimited(delete(path).header("Authorization", local), "MEMBER_REMOVE", membership(last, tenant), tenant, 60);
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND membership_version=1 AND removed_at IS NULL
                FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Boolean.class, tenant, last)).isTrue();
        assertThat(redis.hasKey(stateKey(jdbc, last, tenant))).isFalse();
        UUID otherTenant = anotherTenant();
        String otherScope = tenantAdmin(UUID.randomUUID(), otherTenant);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", last, otherTenant);
        mvc.perform(delete(membershipPath(last, otherTenant, 1)).header("Authorization", otherScope))
                .andExpect(status().isNoContent());
        assertThat(redis.hasKey(alert)).isFalse();
        mvc.perform(delete(path).header("Authorization", otherAdmin)).andExpect(status().isNoContent());
        assertThat(redis.hasKey(alert)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account_tenant WHERE tenant_id=? AND status='REMOVED'
                  AND membership_version=2 AND removed_at IS NOT NULL
                """, Integer.class, tenant)).isEqualTo(20);
    }

    @Test
    void invalidMemberIdsConsumeTheAuthorizedTenantQuota() throws Exception {
        for (int i = 0; i < 10; i++) {
            mvc.perform(delete(TENANTS + "/" + tenant + "/memberships/invalid?expected_version=1").header("Authorization", local))
                    .andExpect(status().isBadRequest());
        }
        UUID target = personal();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", target, tenant);
        assertLimited(delete(membershipPath(target, tenant, 1)).header("Authorization", local),
                "MEMBER_REMOVE", membership(target, tenant), tenant, 60);
    }

    @Test
    void missingMemberConsumesQuotaWithoutSuccessfulRemoval() throws Exception {
        mvc.perform(delete(TENANTS + "/" + tenant + "/memberships/" + UUID.randomUUID() + "?expected_version=1").header("Authorization", local))
                .andExpect(status().isNotFound());
        assertThat(redis.opsForValue().get("iam:limit:remove:" + tenant + ":" + localActor)).isEqualTo("1");
        assertThat(redis.hasKey("iam:alert:MEMBER_REMOVE:" + tenant + ":SUCCESS_THRESHOLD")).isFalse();
    }

    @Test
    void incompleteMemberQueryIsRejectedEvenWhenRemainingParametersAreValid() throws Exception {
        UUID target = personal();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", target, tenant);
        String path = membershipPath(target, tenant, 1);
        for (var request : List.of(get(members),
                patch(path).contentType("application/json").content("{\"member_name\":\"new\"}"),
                delete(path))) {
            mvc.perform(request.header("Authorization", local).requestAttr(Globals.PARAMETER_PARSE_FAILED_ATTR, true))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        }
        assertMemberUnchanged(target);
    }

    @ParameterizedTest
    @ValueSource(strings = {"owner", "member", "session"})
    void memberAuthorizationTimeoutPreventsWrites(String stage) throws Exception {
        UUID target = personal();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", target, tenant);
        UUID id = membership(target, tenant);
        String path = membershipPath(target, tenant, 1);
        var timeout = new QueryTimeoutException("membership authorization timeout");
        switch (stage) {
            case "owner" -> doThrow(timeout).when(jdbc).queryForList(
                    contains("SELECT account_id FROM iam_account_tenant WHERE id=? AND tenant_id=?"),
                    eq(UUID.class), eq(id), eq(tenant));
            case "member" -> doThrow(timeout).when(jdbc).query(contains("FOR UPDATE OF m"),
                    ArgumentMatchers.<RowMapper<Object>>any(), eq(id), eq(target), eq(tenant), eq(1L));
            case "session" -> doThrow(timeout).when(jdbc).query(contains("FOR SHARE OF s"),
                    ArgumentMatchers.<RowMapper<Object>>any(), any(UUID.class), eq(localActor), eq(tenant));
            default -> throw new IllegalArgumentException(stage);
        }
        for (var request : List.of(
                patch(path).contentType("application/json").content("{\"member_name\":\"new\"}"),
                patch(path).contentType("application/json").content("{\"status\":\"DISABLED\"}"),
                delete(path))) {
            mvc.perform(request.header("Authorization", local))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"));
            assertMemberUnchanged(target);
        }
    }

    @Test
    void memberWriteTimeoutIsNotAnAuthorizationFailure() throws Exception {
        UUID target = personal();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", target, tenant);
        UUID id = membership(target, tenant);
        doThrow(new QueryTimeoutException("member write timeout")).when(jdbc)
                .update(startsWith("UPDATE iam_account_tenant SET member_name="), eq("new"),
                        eq(id), eq(target), eq(tenant), eq(1L));
        mvc.perform(patch(membershipPath(target, tenant, 1)).header("Authorization", local)
                        .contentType("application/json").content("{\"member_name\":\"new\"}"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(header().doesNotExist("Retry-After"));
        assertMemberUnchanged(target);
    }

    private void assertMemberUnchanged(UUID target) {
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND membership_version=1 AND member_name IS NULL AND removed_at IS NULL
                FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Boolean.class, tenant, target)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                Integer.class, stateKey(jdbc, target, tenant))).isZero();
    }

    @Test
    void membershipWritesRequireOneSafeVersionAndNeverAcceptAccountPaths() throws Exception {
        UUID target = personal();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", target, tenant);
        String path = TENANTS + "/" + tenant + "/memberships/" + membership(target, tenant);
        for (String query : java.util.List.of("", "?expected_version=0", "?expected_version=9007199254740992",
                "?expected_version=1&expected_version=1", "?expected_version=1&other=1", "?expected_version=1.0")) {
            mvc.perform(patch(path + query).header("Authorization", local).contentType("application/json")
                    .content("{\"status\":\"DISABLED\"}")).andExpect(status().isBadRequest());
        }
        mvc.perform(delete(path).header("Authorization", local)).andExpect(status().isBadRequest());
        mvc.perform(delete(path + "?expected_version=1").header("Authorization", local).content("{}"))
                .andExpect(status().isBadRequest());
        mvc.perform(delete(members + "/" + target).header("Authorization", local)).andExpect(status().is4xxClientError());
        mvc.perform(get(members + "?page=1&page=1").header("Authorization", local)).andExpect(status().isBadRequest());
        mvc.perform(get(members + "?other=1").header("Authorization", local)).andExpect(status().isBadRequest());
        assertThat(com.iam.support.Memberships.current(jdbc, target, tenant).version()).isOne();
        String key = stateKey(jdbc, target, tenant);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, UUID.randomUUID());
        mvc.perform(get(members).header("Authorization", local)).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[?(@.admin_candidate == true)]").isEmpty());
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
    }

    @Test
    void memberLifecycle() throws Exception {
        String body = "{\"phone\":\"13812345678\",\"member_name\":\"本租户员工\"}";
        mvc.perform(post(members).header("Authorization", local).contentType("application/json").content(body))
                .andExpect(status().isMethodNotAllowed()).andExpect(jsonPath("$.initial_password").doesNotExist());
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone='13812345678'")).isEmpty();
        UUID target = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,display_name,account_type)
                VALUES ('13812345678','138****5678','PERSONAL') RETURNING account_id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,member_name) VALUES (?,?,'本租户员工')",
                target, tenant);
        String path = membershipPath(target, tenant, 1);
        mvc.perform(patch(path).header("Authorization", local).contentType("application/json")
                .content("{\"iam_role\":\"TENANT_ADMIN\"}")).andExpect(status().isBadRequest());
        mvc.perform(patch(path).header("Authorization", local).contentType("application/json")
                .content("{\"iam_role\":\"TENANT_ADMIN\",\"status\":\"DISABLED\"}")).andExpect(status().isBadRequest());
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND iam_role='MEMBER' AND membership_version=1
                FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                """, Boolean.class, target, tenant)).isTrue();
        mvc.perform(get(members).param("keyword", "5678").header("Authorization", local))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items[0].phone_masked").value("138****5678"))
                .andExpect(jsonPath("$.items[0].account_id").value(target.toString()))
                .andExpect(jsonPath("$.items[0].membership_id").value(membership(target, tenant).toString()))
                .andExpect(jsonPath("$.items[0].membership_version").value(1))
                .andExpect(jsonPath("$.items[0].admin_candidate").value(true));
        mvc.perform(patch(path).header("Authorization", local).contentType("application/json")
                .content("{\"member_name\":null,\"status\":\"DISABLED\"}")).andExpect(status().isNoContent());
        mvc.perform(get(members).param("keyword", "5678").header("Authorization", local))
                .andExpect(jsonPath("$.items[0].display_name").value("138****5678"))
                .andExpect(jsonPath("$.items[0].member_status").value("DISABLED"))
                .andExpect(jsonPath("$.items[0].admin_candidate").value(false));
        mvc.perform(delete(path).header("Authorization", platform)).andExpect(status().isForbidden());
        mvc.perform(delete(path).header("Authorization", local)).andExpect(status().isConflict());
        mvc.perform(delete(membershipPath(target, tenant, 2)).header("Authorization", local)).andExpect(status().isNoContent());
        mvc.perform(post(members).header("Authorization", local).contentType("application/json").content(body))
                .andExpect(status().isMethodNotAllowed()).andExpect(jsonPath("$.initial_password").doesNotExist());
        assertThat(jdbc.queryForObject("""
                SELECT membership_version FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                AND status='REMOVED' AND removed_at IS NOT NULL
                """, Long.class, tenant, target)).isEqualTo(3);
        assertThat(jdbc.queryForList("""
                SELECT account_id FROM iam_account_tenant WHERE tenant_id=? AND iam_role='TENANT_ADMIN'
                """, UUID.class, tenant)).containsExactly(localActor);
    }

    private MockHttpServletRequestBuilder subscription(UUID scope, UUID product, String status, long expectedVersion) {
        return put(TENANTS + "/" + scope + "/subscriptions/" + product).header("Authorization", platform)
                .contentType("application/json").content("""
                        {"status":"%s","starts_at":0,"expires_at":null,"expected_version":%d}
                        """.formatted(status, expectedVersion));
    }

    @Test
    void recognizedDisableConsumesQuotaBeforePathValidation() throws Exception {
        for (int i = 0; i < 5; i++) {
            String path = i % 2 == 0 ? TENANTS + "/" + tenant + "/subscriptions/invalid"
                    : TENANTS + "/invalid/subscriptions/" + UUID.randomUUID();
            mvc.perform(put(path).header("Authorization", platform).contentType("application/json")
                    .content("""
                            {"status":"DISABLED","starts_at":0,"expires_at":null,"expected_version":0}
                            """)).andExpect(status().isBadRequest());
        }
        UUID product = UUID.randomUUID();
        assertLimited(subscription(tenant, product, "DISABLED", 0), "SUBSCRIPTION_PUT", product, tenant, 600);
    }

    @Test
    void staleSubscriptionWriteIsAuditedAndCountsOnlyAsAnAttempt() throws Exception {
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('STALE','测试') RETURNING id
                """, UUID.class);
        mvc.perform(put(TENANTS + "/" + tenant + "/subscriptions/" + product).header("Authorization", platform)
                .contentType("application/json").content("""
                        {"status":"ACTIVE","starts_at":0,"expires_at":null}
                        """)).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        mvc.perform(subscription(tenant, product, "ACTIVE", 0)).andExpect(status().isOk());
        mvc.perform(subscription(tenant, product, "DISABLED", 0)).andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESOURCE_CONFLICT"));
        assertThat(redis.opsForValue().get("iam:limit:subscription:disable:" + actor)).isEqualTo("1");
        assertThat(redis.hasKey("iam:alert:SUBSCRIPTION_DISABLE:" + actor + ":SUCCESS_THRESHOLD")).isFalse();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='SUBSCRIPTION_PUT'
                    AND result='FAILURE' AND target=? AND summary='RESOURCE_CONFLICT'
                """, Integer.class, actor, product.toString())).isOne();
    }

    @Test
    void subscriptionLimitCountsAttemptsAndAlertCountsOnlyRealTransitionsAcrossTenants() throws Exception {
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('SUBLIMIT','测试') RETURNING id
                """, UUID.class);
        String counter = "iam:limit:subscription:disable:" + actor;
        String successes = "iam:alert:SUBSCRIPTION_DISABLE:" + actor + ":SUCCESS_THRESHOLD";
        UUID initiallyDisabled = anotherTenant();
        mvc.perform(subscription(initiallyDisabled, product, "DISABLED", 0)).andExpect(status().isOk());
        mvc.perform(subscription(initiallyDisabled, product, "DISABLED", 1)).andExpect(status().isOk());
        assertThat(redis.hasKey(successes)).isFalse();
        assertThat(jdbc.queryForObject("""
                SELECT entitlement_version FROM iam_tenant_subscription WHERE tenant_id=? AND product_id=?
                """, Long.class, initiallyDisabled, product)).isOne();
        for (var scope : List.of(tenant, anotherTenant(), anotherTenant())) {
            mvc.perform(subscription(scope, product, "ACTIVE", 0)).andExpect(status().isOk());
            assertThat(redis.hasKey(successes + ":sent")).isFalse();
            mvc.perform(subscription(scope, product, "DISABLED", 1)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.status").value("DISABLED"))
                    .andExpect(jsonPath("$.disabled_now").doesNotExist())
                    .andExpect(jsonPath("$.disabledNow").doesNotExist());
        }
        assertThat(redis.hasKey(successes + ":sent")).isTrue();
        assertThat(redis.opsForValue().get(counter)).isEqualTo("5");
        mvc.perform(subscription(tenant, product, "ACTIVE", 2)).andExpect(status().isOk());
        String state = "iam:entitlement:" + tenant + ":SUBLIMIT";
        String before = redis.opsForValue().get(state);
        assertThat(before).contains("ACTIVE");
        for (int i = 0; i < 3; i++) {
            assertLimited(subscription(tenant, product, "DISABLED", 3), "SUBSCRIPTION_PUT", product, tenant, 600);
        }
        assertThat(redis.hasKey("iam:alert:SUBSCRIPTION_DISABLE:" + actor + ":REPEATED_429:sent")).isTrue();
        assertThat(redis.opsForValue().get(state)).isEqualTo(before);
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND entitlement_version=3 FROM iam_tenant_subscription
                WHERE tenant_id=? AND product_id=?
                """, Boolean.class, tenant, product)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=?)
                   AND NOT EXISTS (SELECT FROM iam_auth_state_outbox WHERE state_key=?)
                """, Boolean.class, state, state)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='SUBSCRIPTION_PUT'
                    AND result='SUCCESS' AND target=?
                """, Integer.class, actor, product.toString())).isEqualTo(9);
    }

    @Test
    void productsAndSubscriptions() throws Exception {
        String products = "/api/admin/products";
        mvc.perform(post(products).header("Authorization", platform).contentType("application/json")
                .content("{\"product_code\":\"REPORT\",\"product_name\":\"报表\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.product_code").value("REPORT"));
        UUID product = jdbc.queryForObject("SELECT id FROM iam_product WHERE product_code='REPORT'", UUID.class);
        mvc.perform(get(products).header("Authorization", platform).param("keyword", "REPORT"))
                .andExpect(jsonPath("$.items[0].product_id").value(product.toString()));
        String base = TENANTS + "/" + tenant + "/subscriptions";
        String body = "{\"expected_version\":0,\"starts_at\":1700000000,\"expires_at\":null,\"status\":\"ACTIVE\"}";
        mvc.perform(put(base + "/" + product).header("Authorization", local).contentType("application/json")
                .content(body)).andExpect(status().isForbidden());
        mvc.perform(put(base + "/" + product).header("Authorization", platform).contentType("application/json")
                .content(body)).andExpect(status().isOk()).andExpect(jsonPath("$.expires_at").hasJsonPath())
                .andExpect(jsonPath("$.entitlement_version").value(1)).andExpect(jsonPath("$.expected_version").doesNotExist())
                .andExpect(jsonPath("$.publication").doesNotExist()).andExpect(jsonPath("$.starts_at").value(1700000000));
        mvc.perform(get(base).header("Authorization", platform))
                .andExpect(jsonPath("$.items[0].entitlement_version").value(1))
                .andExpect(jsonPath("$.items[0].product_id").value(product.toString()));
        mvc.perform(patch(products + "/" + product).header("Authorization", platform).contentType("application/json")
                .content("{\"product_code\":\"OTHER\"}")).andExpect(status().isBadRequest());
        mvc.perform(patch(products + "/" + product).header("Authorization", platform).contentType("application/json")
                .content("{\"status\":\"DISABLED\"}")).andExpect(status().isNoContent());
        assertThat(redis.hasKey("iam:limit:subscription:disable:" + actor)).isFalse();
        // 禁止改码和停用各一次，拒绝事件也须能按动作检索，两条均不可重复。
        assertThat(jdbc.queryForList("""
                SELECT result FROM iam_audit_log WHERE actor_id=? AND action='PRODUCT_UPDATE'
                """, String.class, actor)).containsExactlyInAnyOrder("FAILURE", "SUCCESS");
    }

    @Test
    void productWebEntry() throws Exception {
        String products = "/api/admin/products";
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('ENTRY','入口') RETURNING id
                """, UUID.class);
        UUID other = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('OTHER','其他') RETURNING id
                """, UUID.class);
        mvc.perform(post("/api/admin/clients").header("Authorization", platform).contentType("application/json")
                .content("""
                        {"client_name":"entry-web","product_id":"%s","client_type":"WEB",
                         "redirect_uris":["https://example.org/callback"]}
                        """.formatted(id))).andExpect(status().isOk());
        String client = jdbc.queryForObject("SELECT client_id FROM oauth2_registered_client WHERE client_name='entry-web'",
                String.class);
        String body = """
                {"default_web_client_id":"%s","entry_url":"https://example.org/start"}
                """.formatted(client);
        String path = products + "/" + id;
        mvc.perform(patch(path).header("Authorization", local).contentType("application/json")
                .content(body)).andExpect(status().isForbidden());
        mvc.perform(patch(products + "/" + other).header("Authorization", platform).contentType("application/json")
                .content(body)).andExpect(status().isBadRequest());
        mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                .content(body)).andExpect(status().isNoContent());
        for (String bad : List.of(body.replace("start", "callback"), body.replace("start", "start?q"),
                body.replace("example.org", "other.org"), body.replace("https", "http"),
                body.replace(client, "iam-admin-web"), "{\"entry_url\":null}")) {
            mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                    .content(bad)).andExpect(status().isBadRequest());
        }
        mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                .content("{\"product_name\":\"改名\"}")).andExpect(status().isNoContent());
        mvc.perform(get(products).header("Authorization", platform).param("keyword", "ENTRY"))
                .andExpect(jsonPath("$.items[0].default_web_client_id").value(client))
                .andExpect(jsonPath("$.items[0].entry_url").value("https://example.org/start"));
        mvc.perform(patch(path).header("Authorization", platform).contentType("application/json")
                .content("{\"default_web_client_id\":null,\"entry_url\":null}")).andExpect(status().isNoContent());
        mvc.perform(get(products).header("Authorization", platform).param("keyword", "ENTRY"))
                .andExpect(jsonPath("$.items[0].default_web_client_id").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.items[0].entry_url").doesNotHaveJsonPath());
    }

    @Test
    void clientSecretsAndConfiguration() throws Exception {
        String base = "/api/admin/clients";
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','填报') RETURNING id
                """, UUID.class);
        String web = """
                {"client_name":"report-web","product_id":"%s","client_type":"WEB",
                 "redirect_uris":["https://example.org/callback"]}
                """.formatted(product);
        for (String forbidden : List.of("client_id", "client_secret", "status")) {
            mvc.perform(post(base).header("Authorization", platform).contentType("application/json")
                    .content(web.replace("{", "{\"" + forbidden + "\":null,"))).andExpect(status().isBadRequest());
        }
        mvc.perform(post(base).header("Authorization", platform).contentType("application/json").content(web))
                .andExpect(status().isOk()).andExpect(jsonPath("$.client.client_id").isString())
                .andExpect(jsonPath("$.client.status").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.client_secret").isNotEmpty());
        String id = jdbc.queryForObject("SELECT client_id FROM oauth2_registered_client WHERE client_name='report-web'",
                String.class);
        String path = base + "/" + id;
        mvc.perform(put(path + "/configuration").header("Authorization", platform).contentType("application/json")
                .content("{\"redirect_uris\":[\"https://example.org/new\"]}")).andExpect(status().isNoContent());
        mvc.perform(post(path + "/rotate-secret").header("Authorization", platform)).andExpect(status().isOk())
                .andExpect(jsonPath("$.client_secret").isNotEmpty());
        for (String client : List.of(id, "iam-admin-web")) {
            mvc.perform(put(base + "/" + client + "/status").header("Authorization", platform)
                            .contentType("application/json").content("{\"status\":\"DISABLED\"}"))
                    .andExpect(status().isNotFound());
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='CLIENT_STATUS'",
                Integer.class, actor)).isZero();
        mvc.perform(get(base).header("Authorization", platform).param("keyword", "report-web"))
                .andExpect(jsonPath("$.items[0].client_id").value(id))
                .andExpect(jsonPath("$.items[0].status").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.items[0].redirect_uris[0]").value("https://example.org/new"))
                .andExpect(jsonPath("$.items[0].client_secret").doesNotHaveJsonPath());
        String mini = """
                {"client_name":"report-mini","product_id":"%s","client_type":"WECHAT_MINI",
                 "wechat_app_id":"wx123","wechat_app_secret":"mock-secret"}
                """.formatted(product);
        mvc.perform(post(base).header("Authorization", platform).contentType("application/json").content(mini))
                .andExpect(status().isOk()).andExpect(jsonPath("$.client_secret").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.client.status").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.client.wechat_app_secret").doesNotHaveJsonPath());
        mvc.perform(get(base).header("Authorization", platform))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items[*].status").doesNotHaveJsonPath());
    }

    @Test
    void auditorCanOnlyReadSanitizedEvents() throws Exception {
        String logs = "/api/admin/audit-logs";
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_AUDITOR' WHERE account_id=?", actor);
        mvc.perform(get(TENANTS).header("Authorization", platform)).andExpect(status().isForbidden());
        mvc.perform(get(logs).header("Authorization", local)).andExpect(status().isForbidden());
        mvc.perform(get(logs).header("Authorization", platform).param("action", ""))
                .andExpect(status().isBadRequest());
        String request = UUID.randomUUID().toString();
        jdbc.update("""
                INSERT INTO iam_audit_log(request_id,actor_id,tenant_id,action,target,result,summary,device_info)
                VALUES (?,?,?,'TEST_EVENT','iam_account','FAILURE','free text','private')
                """, request, actor, tenant);
        mvc.perform(get(logs).header("Authorization", platform).param("tenant_id", tenant.toString())
                .param("actor_id", actor.toString()).param("request_id", request).param("action", "TEST_EVENT"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].request_id").value(request))
                .andExpect(jsonPath("$.items[0].summary").value(org.hamcrest.Matchers.nullValue()))
                .andExpect(jsonPath("$.items[0].device_info").doesNotHaveJsonPath())
                .andExpect(jsonPath("$.items[0].ip").doesNotHaveJsonPath());
        mvc.perform(get(logs).header("Authorization", platform).param("action", "TEST_EVENT").param("page", "2"))
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items").isEmpty());
    }

    @Test
    void keyMetadataOnly() throws Exception {
        String keys = "/api/admin/keys";
        mvc.perform(get(keys).header("Authorization", platform)).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0]", org.hamcrest.Matchers.aMapWithSize(4)))
                .andExpect(jsonPath("$.items[0].kid").value("test"))
                .andExpect(jsonPath("$.items[0].status").value("ACTIVE"))
                .andExpect(jsonPath("$.items[0].activated_at").isNumber())
                .andExpect(jsonPath("$.items[0].verify_until").value(org.hamcrest.Matchers.nullValue()));
        mvc.perform(get(keys).header("Authorization", platform).param("page", "2"))
                .andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items").isEmpty());
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_AUDITOR' WHERE account_id=?", actor);
        mvc.perform(get(keys).header("Authorization", platform)).andExpect(status().isForbidden());
    }

    @Test
    void sessionSnapshotAndAdminClientAreRequired() throws Exception {
        jdbc.update("UPDATE iam_refresh_session SET membership_version=2 WHERE account_id=? AND tenant_id=?", localActor, tenant);
        denied("MEMBERSHIP_VERSION_MISMATCH");
        jdbc.update("UPDATE iam_refresh_session SET tenant_version=2 WHERE account_id=? AND tenant_id=?", localActor, tenant);
        denied("TENANT_VERSION_MISMATCH");
        jdbc.update("UPDATE iam_refresh_session SET account_token_version=2 WHERE session_id=?", sid);
        mvc.perform(get(TENANTS).header("Authorization", platform)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("ACCOUNT_VERSION_MISMATCH"));
        mvc.perform(get(TENANTS)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
    }

    @Test
    void disabledUsernameAloneBlocksCreation() throws Exception {
        jdbc.update("""
                INSERT INTO iam_account(username,password_hash,display_name,account_type,status)
                VALUES ('blocked_admin','test','reserved','PLATFORM','DISABLED')
                """);
        mvc.perform(get(CHECK).header("Authorization", platform).param("tenant_code", "BLOCKED"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.available").value(false));
        mvc.perform(post(TENANTS).header("Authorization", platform).contentType("application/json")
                .content("{\"tenant_code\":\"BLOCKED\",\"tenant_name\":\"测试\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("RESOURCE_CONFLICT"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant WHERE tenant_code='blocked'", Integer.class))
                .isZero();
    }
    @Test
    void rosterUnknownCommitIsReadBackWithoutReplaying() throws Exception {
        UUID product = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES ('UNSURE','测试') RETURNING id", UUID.class);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,to_timestamp(0))", tenant, product);
        UUID member = jdbc.queryForObject("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?) RETURNING id",
                UUID.class, personal(), tenant);
        String path = TENANTS + "/" + tenant + "/subscribed-products/" + product + "/admins";
        doAnswer(call -> {
            call.callRealMethod();
            throw new TransactionSystemException("commit outcome unknown");
        }).doCallRealMethod().when(transactions).commit(argThat(status -> status.isNewTransaction()));
        mvc.perform(put(path).header("Authorization", local).contentType("application/json")
                        .content("{\"roster_version\":1,\"membership_ids\":[\"" + member + "\"]}"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.code").value("INTERNAL_ERROR"));
        mvc.perform(get(path).header("Authorization", local)).andExpect(status().isOk())
                .andExpect(jsonPath("$.roster_version").value(2))
                .andExpect(jsonPath("$.items[0].membership_id").value(member.toString()));
    }
}
