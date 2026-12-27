package com.iam.token;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.infrastructure.AuthStateCache;
import com.iam.tenant.MemberTls;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.CannotCreateTransactionException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doThrow;

@TestPropertySource(properties = "iam.issuer=https://iam.test")
class AuthStateLookupIT extends SessionFixture {
    static final MemberTls tls = new MemberTls();
    @LocalServerPort int port;
    @Autowired ObjectMapper json;
    @MockitoSpyBean AuthStateCache cache;
    @MockitoSpyBean PlatformTransactionManager manager;
    @Autowired AuthStateLookup lookup;
    private String body;
    private AuthStateLookup.Context context;

    @DynamicPropertySource
    static void tls(DynamicPropertyRegistry registry) {
        tls.configure(registry);
    }

    @BeforeEach
    void session() {
        create("WEB");
        context = new AuthStateLookup.Context(account, tenant, input("WEB", sid).membership().id(), "FORM", sid);
        redis.delete(context.keys().values());
        body = """
                {"accountId":"%s","tenantId":"%s","membershipId":"%s","productCode":"FORM","sid":"%s"}
                """.formatted(account, tenant, context.membership(), sid);
    }

    private HttpResponse<String> post(HttpClient client, String input) throws Exception {
        var url = URI.create("https://127.0.0.1:" + port + AuthStateLookup.PATH);
        return client.send(HttpRequest.newBuilder(url).header("Content-Type", "application/json")
                .header("X-Product-Code", "FORM").POST(HttpRequest.BodyPublishers.ofString(input)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void requiresServiceProductAndExactOwnership() throws Exception {
        assertThat(post(tls.anonymous, body).statusCode()).isEqualTo(401);
        assertThat(post(tls.service, body.replace("FORM", "OTHER")).statusCode()).isEqualTo(403);
        for (UUID id : new UUID[]{account,tenant,context.membership(),sid}) {
            var response = post(tls.service, body.replace(id.toString(), UUID.randomUUID().toString()));
            assertThat(response.statusCode()).isEqualTo(404);
            assertThat(response.body()).contains("AUTH_CONTEXT_NOT_FOUND");
        }
        for (String input : new String[]{body.replace("FORM","IAM_ADMIN"),
                body.replace("membershipId","membershipIds"),
                body.replace("\"membershipId\":\"" + context.membership() + "\",", ""),
                body.replace("{","{\"membershipId\":\"" + context.membership() + "\","), body.replace("}",",\"x\":1}"),
                body.replace("{","{\"sid\":null,"), body + "{}", body.replace(account.toString(),"1-1-1-1-1")}) {
            assertThat(post(tls.service, input).statusCode()).isEqualTo(400);
        }
        assertThat(redis.countExistingKeys(context.keys().values())).isZero();
    }

    @Test
    void singleMissingKeyReturnsOneCompleteSnapshotOverMutualTls() throws Exception {
        var initial = post(tls.service, body);
        assertThat(initial.statusCode()).isEqualTo(200);
        assertThat(initial.headers().firstValue("Cache-Control")).contains("no-store");
        var expected = json.readTree(initial.body());
        assertThat(expected.at("/entitlement/startsAt").isIntegralNumber()).isTrue();
        for (var key : context.keys().entrySet()) {
            assertThat(redis.delete(key.getValue())).isTrue();
            assertThat(redis.countExistingKeys(context.keys().values())).isEqualTo(4);
            var response = post(tls.service, body);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(json.readTree(response.body())).isEqualTo(expected);
            assertThat(json.readTree(redis.opsForValue().get(key.getValue()))).isEqualTo(expected.get(key.getKey()));
        }
    }

    @Test
    void restoresAllFiveWithTtlAndOriginalTimeWindow() throws Exception {
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=now()+interval '1 day' WHERE tenant_id=?", tenant);
        var response = post(tls.service, body);
        assertThat(response.statusCode()).isEqualTo(200);
        var states = json.readTree(response.body());
        assertThat(states.size()).isEqualTo(5);
        for (var entry : context.keys().entrySet()) {
            assertThat(json.readTree(redis.opsForValue().get(entry.getValue()))).isEqualTo(states.get(entry.getKey()));
            assertThat(redis.getExpire(entry.getValue())).isGreaterThan(600000);
        }
        assertThat(states.at("/entitlement/status").asText()).isEqualTo("ACTIVE");
        assertThat(states.at("/entitlement/expiresAt").isNull()).isTrue();
        assertThat(states.at("/membership/version").asInt()).isEqualTo(4);
        assertThat(states.at("/membership/membershipId").asText()).isEqualTo(context.membership().toString());
        assertThat(states.at("/session/membershipId").asText()).isEqualTo(context.membership().toString());
    }

    @Test
    void guardForAnotherMembershipCannotBlockThisLookup() throws Exception {
        String prefix = "iam:membership:" + account + ":" + tenant;
        UUID operation = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                prefix + ":" + UUID.randomUUID(), operation);
        assertThat(json.readTree(post(tls.service, body).body()).at("/membership/status").asText()).isEqualTo("ACTIVE");
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                context.keys().get("membership"), operation);
        var blocked = json.readTree(post(tls.service, body).body()).get("membership");
        assertThat(blocked.size()).isEqualTo(2);
        assertThat(blocked.path("status").asText()).isEqualTo("BLOCKED");
        assertThat(blocked.path("operationId").asText()).isEqualTo(operation.toString());
    }

    @Test
    void reflectsGuardAndNeverOverwritesNewerOrRevokedState() throws Exception {
        UUID operation = UUID.randomUUID();
        var keys = context.keys();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", keys.get("account"), operation);
        redis.opsForValue().set(keys.get("membership"), "{\"status\":\"DISABLED\",\"version\":9,\"membershipId\":\"" + context.membership() + "\"}");
        redis.opsForValue().set(keys.get("session"), "{\"status\":\"REVOKED\"}");
        redis.opsForValue().set(keys.get("tenant"), "{\"status\":\"BLOCKED\",\"operationId\":\"" + operation + "\"}");
        var states = json.readTree(post(tls.service, body).body());
        assertThat(states.get("account").size()).isEqualTo(2);
        assertThat(states.at("/account/operationId").asText()).isEqualTo(operation.toString());
        assertThat(redis.hasKey(keys.get("account"))).isFalse();
        assertThat(redis.opsForValue().get(keys.get("membership"))).contains("DISABLED");
        assertThat(redis.opsForValue().get(keys.get("tenant"))).contains("BLOCKED");
        assertThat(redis.opsForValue().get(keys.get("session"))).contains("REVOKED");
    }

    @Test
    void internalJsonUsesUtf8InBothDirections() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + port + AuthStateLookup.PATH))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json;charset=UTF-16LE, application/json;q=0.9");
        var invalid = request.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_16LE)).build();
        assertThat(tls.service.send(invalid, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(400);
        assertThat(redis.countExistingKeys(context.keys().values())).isZero();
        var valid = request.POST(HttpRequest.BodyPublishers.ofString(body)).build();
        var response = tls.service.send(valid, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(json.readTree(response.body()).at("/session/status").asText()).isEqualTo("ACTIVE");
    }

    @Test
    void repairsBrokenValuesWithoutReplacingDenialsOrLaterVersions() throws Exception {
        var keys = context.keys();
        redis.opsForValue().set(keys.get("account"), "{");
        redis.opsForValue().set(keys.get("session"), "{}");
        redis.opsForValue().set(keys.get("membership"), "{\"status\":\"DISABLED\",\"version\":9,\"membershipId\":\"" + context.membership() + "\"}");
        redis.opsForValue().set(keys.get("entitlement"), "{}");
        redis.opsForValue().set(keys.get("tenant"), "{\"status\":\"BLOCKED\"}");
        var result = lookup.read(context);
        for (String field : new String[]{"account", "session", "entitlement"}) {
            assertThat(redis.opsForValue().get(keys.get(field))).isEqualTo(result.get(field));
            assertThat(redis.getExpire(keys.get(field))).isPositive();
        }
        assertThat(redis.opsForValue().get(keys.get("membership"))).contains("DISABLED");
        assertThat(redis.opsForValue().get(keys.get("tenant"))).contains("BLOCKED");
        assertThat(jdbc.queryForList("SELECT state_key FROM iam_auth_state_outbox WHERE state_key=?",
                keys.get("account"))).isEmpty();
    }

    @Test
    void onlyValidLaterValuesPreventRecovery() throws Exception {
        var keys = context.keys();
        var session = (com.fasterxml.jackson.databind.node.ObjectNode) json.readTree(
                AuthStateService.sessionSnapshot(jdbc, sid));
        long idle = session.get("idleExpiresAt").asLong();
        redis.opsForValue().set(keys.get("session"), session.put("idleExpiresAt", idle + 0.5).toString());
        redis.opsForValue().set(keys.get("account"), "{\"status\":\"ACTIVE\",\"version\":2.5}");
        redis.opsForValue().set(keys.get("tenant"), "{\"status\":\"ACTIVE\",\"version\":9007199254740992}");
        redis.opsForValue().set(keys.get("entitlement"), "{\"version\":6}");
        var result = lookup.read(context);
        for (String name : new String[]{"session", "account", "tenant", "entitlement"}) {
            assertThat(redis.opsForValue().get(keys.get(name))).isEqualTo(result.get(name));
        }
        String renewed = session.put("idleExpiresAt", idle + 60).toString();
        redis.opsForValue().set(keys.get("session"), renewed);
        lookup.read(context);
        assertThat(redis.opsForValue().get(keys.get("session"))).isEqualTo(renewed);
    }

    @Test
    void wrongMembershipDoesNotProtectAnUnrelatedHigherVersionOrDeadline() throws Exception {
        String old = "iam:membership:" + account + ":" + tenant;
        redis.opsForValue().set(old, "legacy");
        var initial = lookup.read(context);
        for (String field : new String[]{"session", "membership"}) {
            var value = json.readValue(initial.get(field), com.fasterxml.jackson.databind.node.ObjectNode.class);
            value.put("membershipId", UUID.randomUUID().toString());
            String counter = field.equals("membership") ? "version" : "idleExpiresAt";
            value.put(counter, value.get(counter).asLong() + 5);
            redis.opsForValue().set(context.keys().get(field), value.toString());
        }
        lookup.read(context);
        for (String field : new String[]{"session", "membership"}) {
            assertThat(redis.opsForValue().get(context.keys().get(field))).isEqualTo(initial.get(field));
        }
        assertThat(redis.opsForValue().get(old)).isEqualTo("legacy");
    }

    @Test
    void extraFieldsInvalidateOtherwiseNewerSnapshots() throws Exception {
        var keys = context.keys();
        var initial = lookup.read(context);
        for (var entry : initial.entrySet()) {
            var value = json.readValue(entry.getValue(), com.fasterxml.jackson.databind.node.ObjectNode.class);
            if (entry.getKey().equals("session")) {
                value.put("idleExpiresAt", value.get("idleExpiresAt").asLong() + 60);
            } else {
                value.put("version", value.get("version").asLong() + 1);
            }
            value.put("extra", true);
            redis.opsForValue().set(keys.get(entry.getKey()), value.toString());
        }
        var result = lookup.read(context);
        for (var entry : result.entrySet()) {
            assertThat(redis.opsForValue().get(keys.get(entry.getKey()))).isEqualTo(entry.getValue());
        }
    }

    @Test
    void compensationWaitsForSessionBeforeClaimingAccountOutbox() throws Exception {
        doThrow(new RedisConnectionFailureException("offline")).when(cache).beginLookup(anyList());
        String accountKey = context.keys().get("account");
        try (var worker = Executors.newSingleThreadExecutor()) {
            var pending = new TransactionTemplate(manager).execute(tx -> {
                // 模拟全局退出持有会话行，等回源阻塞后再登记账号任务。
                jdbc.queryForObject("SELECT session_id FROM iam_refresh_session WHERE session_id=? FOR UPDATE",
                        UUID.class, sid);
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var read = worker.submit(() -> lookup.read(context));
                await().atMost(Duration.ofSeconds(5)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                jdbc.execute("SET LOCAL lock_timeout = '2s'");
                jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", accountKey);
                return read;
            });
            assertThat(pending.get(5, TimeUnit.SECONDS)).containsKey("session");
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE state_key=?",
                    Integer.class, accountKey)).isOne();
        }
    }

    @Test
    void redisFailureStillReturnsPgAndEnqueuesThenRepairs() throws Exception {
        doThrow(new RedisConnectionFailureException("offline")).when(cache).beginLookup(anyList());
        var response = post(tls.service, body);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(json.readTree(response.body()).at("/account/version").asInt()).isEqualTo(2);
        for (String key : context.keys().values()) {
            outbox.retry(key);
            assertThat(redis.hasKey(key)).isTrue();
        }
    }

    @Test
    void unavailableSnapshotWithRedisDownFailsClosed() throws Exception {
        doThrow(new RedisConnectionFailureException("offline")).when(cache).beginLookup(anyList());
        doThrow(new CannotCreateTransactionException("offline")).when(manager)
                .getTransaction(argThat(definition -> definition != null && definition.isReadOnly()));
        var response = post(tls.service, body);
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.body()).contains("AUTH_STATE_UNAVAILABLE").doesNotContain("offline");
    }

    @Test
    void limitIsIndependentOfRedisAndResets() throws Exception {
        clock.advance(Duration.ofMinutes(1));
        for (int i = 0; i < 120; i++) {
            lookup.limit("form-api");
        }
        var response = post(tls.service, body);
        assertThat(response.statusCode()).isEqualTo(429);
        assertThat(response.headers().firstValue("Retry-After")).contains("60");
        clock.advance(Duration.ofMinutes(1));
        assertThat(post(tls.service, body).statusCode()).isEqualTo(200);
    }
}
