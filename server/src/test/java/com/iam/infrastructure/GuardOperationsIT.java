package com.iam.infrastructure;

import java.net.URI;
import java.time.Clock;
import java.util.Date;
import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.support.ContainerIntegrationTest;
import com.iam.token.AuthStateService;
import com.iam.token.GuardOperations;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@AutoConfigureMockMvc
@TestPropertySource(properties = "iam.issuer=https://iam.test")
class GuardOperationsIT extends ContainerIntegrationTest {
    private static final String PATH = "/api/admin/auth-state/guards";
    @Autowired GuardOperations guards;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired MeterRegistry meters;
    @Autowired AuthStateTransactions transactions;
    @Autowired MockMvc mvc;
    @Autowired Clock clock;

    final UUID id = UUID.randomUUID();
    final AuthStateKey key = new AuthStateKey("iam:tenant:" + id);
    final UUID operation = UUID.randomUUID();

    @BeforeEach
    void setup() {
        jdbc.update("DELETE FROM iam_auth_state_guard");
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name) VALUES (?,?,'test')",
                id, "t" + id.toString().substring(0, 8));
    }

    @Test
    void rejectedRequestsAreAuditedByApplicationPath() throws Exception {
        String count = "SELECT count(*) FROM iam_audit_log WHERE action=? AND target=? AND result='FAILURE'";
        long outbox = jdbc.queryForObject(count, Long.class, "OUTBOX_LIST", "iam_auth_state_outbox");
        long guards = jdbc.queryForObject(count, Long.class, "GUARD_LIST", "iam_auth_state_guard");

        mvc.perform(get(URI.create("/api/admin/auth-state/%6Futbox"))).andExpect(status().isUnauthorized());
        assertThat(jdbc.queryForObject(count, Long.class, "OUTBOX_LIST", "iam_auth_state_outbox"))
                .isEqualTo(outbox + 1);

        String context = "/auth-state/outbox";
        mvc.perform(get(context + PATH).contextPath(context)).andExpect(status().isUnauthorized());
        assertThat(jdbc.queryForObject(count, Long.class, "GUARD_LIST", "iam_auth_state_guard"))
                .isEqualTo(guards + 1);
    }

    @Test
    void firstSubscriptionRollbackCanBeRecoveredAndCreatedAgain() {
        var cache = new AuthStateCache(redis);
        var service = new AuthStateService(transactions, jdbc, cache);
        var subscription = new AuthStateKey("iam:entitlement:" + id + ":FORM");
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','Form') ON CONFLICT DO NOTHING");
        Runnable create = () -> assertThat(jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id, product_id, starts_at)
                SELECT ?,id,date_trunc('second',now()) FROM iam_product WHERE product_code='FORM'
                """, id)).isOne();
        assertThatThrownBy(() -> service.change(List.of(subscription), () -> {}, () -> {
            create.run();
            throw new IllegalStateException("rollback");
        })).isInstanceOf(IllegalStateException.class).hasMessage("rollback");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant_subscription WHERE tenant_id=?",
                Integer.class, id)).isZero();
        jdbc.update("UPDATE iam_auth_state_guard SET created_at=now()-interval '6 minutes' WHERE state_key=?",
                subscription.value());
        UUID op = guards.list(1, 1).items().getFirst().operation_id();
        assertThat(redis.opsForValue().get(subscription.value())).contains("BLOCKED");
        guards.recover(subscription, op);
        assertThat(redis.hasKey(subscription.value())).isFalse();
        assertThat(cache.block(subscription.value(), op)).isFalse();
        assertThat(guards.list(1, 1).total()).isZero();
        assertThat(service.change(List.of(subscription), () -> {}, create)).isEqualTo(AuthStateService.Result.PUBLISHED);
        assertThat(redis.opsForValue().get(subscription.value())).contains("ACTIVE");
    }

    @Test
    void missingRowRequiresProvenAbsenceAndNoPendingPublication() {
        insertGuard();
        expire();
        jdbc.update("DELETE FROM iam_tenant WHERE tenant_id=?", id);
        var cache = new AuthStateCache(redis);
        cache.prepareBlock(operation);
        assertThat(cache.block(key.value(), operation)).isTrue();
        for (Boolean before : new Boolean[]{null, true, false}) {
            jdbc.update("UPDATE iam_auth_state_guard SET existed_before=? WHERE state_key=?", before, key.value());
            if (Boolean.FALSE.equals(before)) {
                jdbc.update("INSERT INTO iam_auth_state_outbox(state_key,guard_id) VALUES (?,?)", key.value(), operation);
            }
            assertThatThrownBy(() -> guards.recover(key, operation)).isInstanceOfSatisfying(BusinessException.class,
                    ex -> assertThat(ex.code()).isEqualTo(ErrorCode.NOT_FOUND));
            assertThat(redis.opsForValue().get(key.value())).contains("BLOCKED");
        }
        assertThat(jdbc.update("DELETE FROM iam_auth_state_outbox WHERE state_key=?", key.value())).isOne();
        for (String existing : List.of("{\"status\":\"ACTIVE\",\"version\":1}",
                "{\"status\":\"BLOCKED\",\"operationId\":\"" + UUID.randomUUID() + "\"}")) {
            redis.opsForValue().set(key.value(), existing);
            assertThatThrownBy(() -> guards.recover(key, operation)).isInstanceOfSatisfying(BusinessException.class,
                    ex -> assertThat(ex.code()).isEqualTo(ErrorCode.RESOURCE_CONFLICT));
            assertThat(redis.opsForValue().get(key.value())).isEqualTo(existing);
        }
        redis.delete(key.value());
        guards.recover(key, operation);
        assertThat(redis.hasKey(key.value())).isFalse();
        assertThat(guards.list(1, 1).total()).isZero();
    }

    private void insertGuard() {
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key.value(), operation);
    }

    private void expire() {
        jdbc.update("UPDATE iam_auth_state_guard SET created_at=now()-interval '6 minutes' WHERE state_key=?", key.value());
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void onlyTimedOutGuardsCanBeRecoveredAndCountFallsAfterRecovery(CapturedOutput output) {
        insertGuard();
        assertThat(guards.list(1, 10).total()).isZero();
        assertThatThrownBy(() -> guards.recover(key, operation)).isInstanceOf(BusinessException.class);
        expire();
        guards.scan();
        assertThat(output.getAll()).contains("overdueGuards=1 oldestSeconds=");
        var overdue = meters.get("iam.auth.state.guard.overdue").gauge();
        assertThat(overdue.value()).isOne();
        assertThat(meters.get("iam.auth.state.guard.oldest.seconds").gauge().value()).isGreaterThanOrEqualTo(360);
        assertThatThrownBy(() -> guards.recover(key, UUID.randomUUID())).isInstanceOf(BusinessException.class);
        assertThat(redis.hasKey(key.value())).isFalse();
        guards.recover(key, operation);
        guards.scan();
        assertThat(overdue.value()).isZero();
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertThat(redis.getExpire(key.value())).isPositive();
    }

    @Test
    void foreignProtectionAndNewerVersionsSurviveRetries() {
        insertGuard();
        expire();
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key,guard_id) VALUES (?,?)", key.value(), operation);
        for (String value : List.of("{\"status\":\"BLOCKED\",\"operationId\":\"" + UUID.randomUUID() + "\"}",
                "{\"status\":\"DISABLED\",\"version\":2}")) {
            redis.opsForValue().set(key.value(), value);
            assertThatThrownBy(() -> guards.recover(key, operation)).isInstanceOf(BusinessException.class);
            assertThat(redis.opsForValue().get(key.value())).isEqualTo(value);
            assertThat(guards.list(1, 10).total()).isOne();
        }
        jdbc.update("UPDATE iam_tenant SET status='DISABLED',tenant_version=2 WHERE tenant_id=?", id);
        guards.recover(key, operation);
        assertThat(redis.getExpire(key.value())).isPositive();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE state_key=?",
                Integer.class, key.value())).isZero();
        assertThatThrownBy(() -> guards.recover(key, operation)).isInstanceOfSatisfying(BusinessException.class,
                ex -> assertThat(ex.code()).isEqualTo(ErrorCode.NOT_FOUND));
    }

    @Test
    void rollbackRestoresOriginalStateWithoutRepeatingTheMutation() {
        var service = new AuthStateService(transactions, jdbc, new AuthStateCache(redis));
        assertThatThrownBy(() -> service.change(List.of(key), () -> {}, () -> {
            jdbc.update("UPDATE iam_tenant SET status='DISABLED' WHERE tenant_id=?", id);
            throw new IllegalStateException("rollback");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(redis.opsForValue().get(key.value())).contains("BLOCKED");
        expire();
        guards.recover(key, guards.list(1, 1).items().getFirst().operation_id());
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertThat(guards.list(1, 1).total()).isZero();
    }

    @Test
    void recoveryCancelsDelayedBlockBeforeMutation() {
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean block(String name, UUID op) {
                expire();
                guards.recover(key, op);
                return super.block(name, op);
            }
        };
        var service = new AuthStateService(transactions, jdbc, cache);
        assertThatThrownBy(() -> service.change(List.of(key), () -> {}, () -> fail("mutation")))
                .isInstanceOf(BusinessException.class);
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertThat(guards.list(1, 1).items()).isEmpty();
    }

    @Test
    void guardedCacheMissCannotCancelRecovery() {
        insertGuard();
        expire();
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean recover(AuthStateKey target, UUID owner, java.util.function.Supplier<String> read) {
                return super.recover(target, owner, () -> {
                    String snapshot = read.get();
                    assertThat(new AuthStateService(transactions, jdbc, this).refillMissing(target)).isFalse();
                    return snapshot;
                });
            }
        };
        new GuardOperations(jdbc, transactions, cache, new io.micrometer.core.instrument.simple.SimpleMeterRegistry(),
                300).recover(key, operation);
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertThat(guards.list(1, 10).total()).isZero();
    }

    @Test
    void platformSessionRequiredForListAndAuditedRecovery() throws Exception {
        insertGuard();
        expire();
        var cache = new AuthStateCache(redis);
        cache.prepareBlock(operation);
        assertThat(cache.block(key.value(), operation)).isTrue();
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        UUID sid = UUID.randomUUID();
        jdbc.update("UPDATE iam_account SET must_change_password=false,platform_role='PLATFORM_AUDITOR' WHERE account_id=?", actor);
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,client_id,client_type,audience,
                  account_token_version,idle_expires_at,absolute_expires_at)
                VALUES (?,?,'iam-admin-web','WEB','IAM_ADMIN',1,now()+interval '1 day',now()+interval '2 days')
                """, sid, actor);
        String bearer = token(actor, sid);
        String body = "{\"state_key\":\"" + key.value() + "\",\"operation_id\":\"" + operation + "\"}";
        mvc.perform(get(PATH)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer).contentType("application/json")
                .content(body)).andExpect(status().isForbidden());
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN' WHERE account_id=?", actor);
        mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].operation_id").value(operation.toString()))
                .andExpect(jsonPath("$.total").value(1));
        mvc.perform(get(PATH + "?size=101").header("Authorization", bearer)).andExpect(status().isBadRequest());
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer).contentType("application/json")
                .content(body.replace("iam:tenant:", "iam:session:state:"))).andExpect(status().isBadRequest());
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer).contentType("application/json")
                .content(body)).andExpect(status().isNoContent());
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertThat(jdbc.queryForList("SELECT result FROM iam_audit_log WHERE actor_id=? AND action='GUARD_RECOVER'",
                String.class, actor)).containsExactlyInAnyOrder("FAILURE", "FAILURE", "SUCCESS");
        UUID second = UUID.randomUUID();
        String secondKey = "iam:tenant:" + second;
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name) VALUES (?,?,'second')",
                second, "t" + second.toString().substring(0, 8));
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id,created_at) VALUES (?,?,now()-interval '6 minutes')",
                secondKey, operation);
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer).contentType("application/json")
                .content(body.replace(key.value(), secondKey))).andExpect(status().isNoContent());
        assertThat(jdbc.queryForList("""
                SELECT target FROM iam_audit_log WHERE actor_id=? AND action='GUARD_RECOVER'
                AND result='SUCCESS' AND summary LIKE ? AND target='iam:tenant:' || tenant_id::text
                """, String.class, actor, "%" + operation + "%")).containsExactlyInAnyOrder(key.value(), secondKey);

        checkOutbox(bearer);
        checkNonCanonicalOperation(bearer);
        jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", actor);
        mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("ACCOUNT_VERSION_MISMATCH"));
    }

    @Test
    void platformStateFailuresHaveDistinctCodes() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        UUID sid = UUID.randomUUID();
        jdbc.update("UPDATE iam_account SET must_change_password=false,platform_role='PLATFORM_ADMIN' WHERE account_id=?", actor);
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,client_id,client_type,audience,
                  account_token_version,idle_expires_at,absolute_expires_at)
                SELECT ?,account_id,'iam-admin-web','WEB','IAM_ADMIN',account_token_version,
                       now()+interval '1 day',now()+interval '2 days' FROM iam_account WHERE account_id=?
                """, sid, actor);
        String bearer = token(actor, sid);
        mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isOk());
        String failures = "SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='GUARD_LIST' AND result='FAILURE'";
        int before = jdbc.queryForObject(failures, Integer.class, actor);
        String accountKey = "iam:account:ver:" + actor;
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", accountKey, operation);
        mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"));
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", accountKey);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", actor);
        mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("ACCOUNT_DISABLED"));
        jdbc.update("UPDATE iam_account SET status='ACTIVE' WHERE account_id=?", actor);
        jdbc.update("UPDATE iam_refresh_session SET status='REVOKED',revoked_at=now() WHERE session_id=?", sid);
        mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("SESSION_REVOKED"));
        assertThat(jdbc.queryForObject(failures, Integer.class, actor)).isEqualTo(before + 3);
    }

    @Test
    void expiredTokenSignalsRefresh() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        mvc.perform(get(PATH).header("Authorization", token(actor, UUID.randomUUID(), null, 0)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("TOKEN_EXPIRED"));
    }

    @Test
    void deniedTenantAdminIsAuditedWithSignedIdentity() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        UUID sid = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN')",
                actor, id);
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,audience,
                  account_token_version,tenant_version,membership_version,idle_expires_at,absolute_expires_at)
                SELECT ?,account_id,?,?,'iam-admin-web','WEB','IAM_ADMIN',account_token_version,1,1,
                       now()+interval '1 day',now()+interval '2 days' FROM iam_account WHERE account_id=?
                """, sid, id, com.iam.support.Memberships.current(jdbc, actor, id).id(), actor);
        mvc.perform(get(PATH).header("Authorization", token(actor, sid, id, 600))).andExpect(status().isForbidden());
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND tenant_id=?
                AND action='GUARD_LIST' AND result='FAILURE'
                """, Integer.class, actor, id)).isOne();
    }

    @Test
    void businessTokenIsDeniedAndOnlyVerifiedIdentityIsAudited() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        String bearer = token(actor, UUID.randomUUID(), id, 600, true);
        String auditCount = """
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND tenant_id=?
                AND action='GUARD_RECOVER' AND result='FAILURE'
                """;
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("FORBIDDEN_ADMIN_SCOPE"));
        assertThat(jdbc.queryForObject(auditCount, Integer.class, actor, id)).isOne();

        // 轮换测试公钥，同一令牌不再能通过验签。
        token(actor, UUID.randomUUID());
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer)).andExpect(status().isUnauthorized());
        assertThat(jdbc.queryForObject(auditCount, Integer.class, actor, id)).isOne();
    }

    private String token(UUID actor, UUID sid) throws Exception {
        return token(actor, sid, null, 600);
    }

    private String token(UUID actor, UUID sid, UUID tenant, int remaining) throws Exception {
        return token(actor, sid, tenant, remaining, false);
    }

    private String token(UUID actor, UUID sid, UUID tenant, int remaining, boolean business) throws Exception {
        return token(actor, sid, tenant, remaining, business, payload -> {});
    }

    private void checkOutbox(String bearer) throws Exception {
        String path = "/api/admin/auth-state/outbox";
        String json = "{\"state_key\":\"" + key.value() + "\"}";
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key,retry_count) VALUES (?,12)", key.value());
        mvc.perform(get(path)).andExpect(status().isUnauthorized());
        mvc.perform(get(path).header("Authorization", bearer)).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].retry_count").value(12));
        mvc.perform(post(path + "/retry").header("Authorization", bearer).contentType("application/json")
                .content(json.replace("iam:tenant:", "invalid:"))).andExpect(status().isBadRequest());
        mvc.perform(post(path + "/retry").header("Authorization", bearer).contentType("application/json")
                .content(json)).andExpect(status().isNoContent());
        mvc.perform(post(path + "/retry").header("Authorization", bearer).contentType("application/json")
                .content(json)).andExpect(status().isNotFound());
        assertThat(jdbc.queryForList("""
                SELECT result FROM iam_audit_log WHERE action='OUTBOX_RETRY' AND target=? AND tenant_id=?
                """, String.class, key.value(), id)).containsExactlyInAnyOrder("SUCCESS", "FAILURE");
    }

    private void checkNonCanonicalOperation(String bearer) throws Exception {
        String upper = "ABCDEFAB-1234-4321-8123-123456789012";
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key.value(), UUID.fromString(upper));
        expire();
        String body = "{\"state_key\":\"" + key.value() + "\",\"operation_id\":\"" + upper + "\"}";
        mvc.perform(post(PATH + "/recover").header("Authorization", bearer)
                .contentType("application/json").content(body)).andExpect(status().isBadRequest());
        assertThat(guards.list(1, 1).total()).isOne();
    }

    @Test
    void signedNonCanonicalSubjectIsInvalid() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        String badSubject = token(actor, UUID.randomUUID(), id, 600, true,
                payload -> payload.put("sub", "ABCDEFAB-1234-4321-8123-123456789012"));
        mvc.perform(get(PATH).header("Authorization", badSubject)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
    }

    @Test
    void invalidKeyIdIsAuditedAsAnonymousInvalidToken() throws Exception {
        String count = "SELECT count(*) FROM iam_audit_log WHERE actor_id IS NULL AND action='GUARD_LIST' AND result='FAILURE'";
        int before = jdbc.queryForObject(count, Integer.class);
        var header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("bad" + (char) 0 + "kid").build();
        var token = new com.nimbusds.jose.JWSObject(header, new com.nimbusds.jose.Payload("{}"));
        token.sign(new RSASSASigner(new RSAKeyGenerator(2048).generate()));
        mvc.perform(get(PATH).header("Authorization", "Bearer " + token.serialize()))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        assertThat(jdbc.queryForObject(count, Integer.class)).isEqualTo(before + 1);
    }

    @Test
    void malformedAudienceIsInvalidEvenWhenSigned() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        for (Object aud : List.of("IAM_ADMIN", List.of(), List.of("IAM_ADMIN", "FORM"))) {
            String bearer = token(actor, UUID.randomUUID(), null, 600, false, payload -> payload.put("aud", aud));
            mvc.perform(get(PATH).header("Authorization", bearer)).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        }
    }

    @Test
    void invalidClaimsTakePrecedenceOverExpiryAndScope() throws Exception {
        UUID actor = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        String missingSid = token(actor, UUID.randomUUID(), null, 0, false, payload -> payload.remove("sid"));
        mvc.perform(get(PATH).header("Authorization", missingSid)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        String zeroVersion = token(actor, UUID.randomUUID(), id, 600, true, payload -> payload.put("tenant_version", 0));
        mvc.perform(get(PATH).header("Authorization", zeroVersion)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND tenant_id=?",
                Integer.class, actor, id)).isZero();
    }

    private String token(UUID actor, UUID sid, UUID tenant, int remaining, boolean business,
                         java.util.function.Consumer<java.util.Map<String, Object>> customize) throws Exception {
        var rsa = new RSAKeyGenerator(2048).keyID("test").generate();
        jdbc.update("UPDATE iam_jwk_key SET kid='test',public_jwk=?::jsonb WHERE status='ACTIVE'",
                rsa.toPublicJWK().toJSONString());
        var claims = new JWTClaimsSet.Builder().issuer("https://iam.test").subject(actor.toString())
                .issueTime(Date.from(clock.instant().minusSeconds(60)))
                .expirationTime(Date.from(clock.instant().plusSeconds(remaining)))
                .jwtID(UUID.randomUUID().toString()).claim("client_id", "iam-admin-web").claim("client_type", "WEB")
                .claim("sid", sid.toString()).claim("account_token_version", jdbc.queryForObject(
                        "SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, actor)).build();
        var payload = claims.toJSONObject();
        if (tenant != null) {
            payload.put("tenant_id", tenant.toString());
            payload.put("tenant_version", 1);
            payload.put("membership_version", 1);
        }
        if (business) {
            payload.put("aud", List.of("FORM"));
            payload.put("membership_id", UUID.randomUUID().toString());
            payload.put("client_id", com.iam.client.ClientIds.newBusinessClientId());
            payload.put("entitlement_version", 1);
            payload.put("authz_version", 1);
        } else {
            payload.put("aud", List.of("IAM_ADMIN"));
        }
        customize.accept(payload);
        var token = new com.nimbusds.jose.JWSObject(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test").build(),
                new com.nimbusds.jose.Payload(payload));
        token.sign(new RSASSASigner(rsa));
        return "Bearer " + token.serialize();
    }
}
