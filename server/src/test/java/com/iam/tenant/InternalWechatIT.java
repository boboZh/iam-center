package com.iam.tenant;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.client.ClientIds;
import com.iam.common.SessionDigest;
import com.iam.identity.MockWechatServer;
import com.iam.identity.WechatCodeExchange;
import com.iam.identity.WechatPhoneVerifyProvider;
import com.iam.identity.WechatStableTokenClient.Usage;
import com.iam.identity.WechatStableTokenClient;
import com.iam.infrastructure.WechatSecrets;
import com.iam.support.ContainerIntegrationTest;
import com.iam.token.AccessTokenVerifier;
import com.zaxxer.hikari.HikariDataSource;
import io.micrometer.core.instrument.MeterRegistry;
import org.apache.coyote.AbstractProtocol;
import org.apache.tomcat.util.threads.ThreadPoolExecutor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.embedded.tomcat.TomcatWebServer;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(OutputCaptureExtension.class)
class InternalWechatIT extends ContainerIntegrationTest {
    static final MemberTls tls = new MemberTls();
    static final String CLIENT = ClientIds.newBusinessClientId();
    static final String TOKEN = WechatServiceAccess.TOKEN;
    static final String LIMIT = "iam:limit:wechat:store-worker:";
    static final String CONFIG = "iam.internal.wechat.store-worker.";
    @MockitoBean WechatStableTokenClient upstream;
    @MockitoBean WechatCodeExchange exchange;
    @MockitoBean WechatPhoneVerifyProvider phones;
    @Autowired AccessTokenVerifier verifier;
    @Autowired Clock clock;
    @Autowired WechatSecrets secrets;
    @LocalServerPort int port;
    final String app = "wx-" + UUID.randomUUID();
    final String request = "{\"client_id\":\"" + CLIENT + "\"}";
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired ObjectMapper json;
    final UUID tenant = UUID.randomUUID();
    final String recipients = WechatServiceAccess.RECIPIENT.replace("{tenant}", tenant.toString());

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        tls.configure(registry);
        registry.add("iam.issuer", () -> "https://iam.test");
        registry.add("iam.internal.services[0].service-id", () -> "store-api");
        register(registry, 1, tls.otherFingerprint);
        register(registry, 2, tls.deniedFingerprint);
        for (String operation : new String[]{"token", "recipient"}) {
            registry.add(CONFIG + operation + ".clients[0]", () -> CLIENT);
            registry.add(CONFIG + operation + ".per-minute", () -> 500);
        }
    }

    private static void register(DynamicPropertyRegistry registry, int index, String fingerprint) {
        String key = "iam.internal.services[" + index + "].";
        registry.add(key + "service-id", () -> "store-worker");
        registry.add(key + "product-code", () -> "FORM");
        registry.add(key + "certificate-sha256", () -> fingerprint);
        registry.add(key + "sources[0]", () -> "127.0.0.1");
    }

    @BeforeEach
    void resetLimits() {
        redis.delete(LIMIT + "WECHAT_TOKEN");
        redis.delete(LIMIT + "WECHAT_RECIPIENT");
    }

    @BeforeEach
    void registerClient() {
        registerMini(CLIENT, app);
    }

    private void registerMini(String clientId, String app) {
        var clients = new JdbcRegisteredClientRepository(jdbc);
        if (clients.findByClientId(clientId) == null) {
            clients.save(RegisteredClient.withId(UUID.randomUUID().toString()).clientId(clientId)
                    .authorizationGrantType(new AuthorizationGrantType("urn:iam:wechat-mini"))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).build());
        }
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','Form') ON CONFLICT(product_code) DO UPDATE SET status='ACTIVE'");
        var value = secrets.encrypt(clientId, app, "mock-secret");
        jdbc.update("""
                INSERT INTO iam_client_metadata(registered_client_id,product_id,client_type,wechat_app_id,
                    wechat_app_secret_ciphertext,wechat_app_secret_key_version)
                SELECT ?,id,'WECHAT_MINI',?,?,? FROM iam_product WHERE product_code='FORM'
                ON CONFLICT (registered_client_id) DO UPDATE SET product_id=excluded.product_id,
                    wechat_app_id=excluded.wechat_app_id,wechat_app_secret_ciphertext=excluded.wechat_app_secret_ciphertext
                """, clients.findByClientId(clientId).getId(), app, value.ciphertext(), value.version());
    }

    @Test
    void tokenResponseOnlyForGrantedAppAndVersionsAreCompared(CapturedOutput logs) throws Exception {
        when(upstream.fetch(any(), eq(Usage.BACKGROUND))).thenAnswer(call ->
                new WechatStableTokenClient.Token("private-worker-token", clock.instant().plusSeconds(7200)));
        var response = post(tls.other, TOKEN, request);
        assertThat(response.statusCode()).isEqualTo(200);
        var result = json.readTree(response.body());
        assertThat(result.size()).isEqualTo(4);
        assertThat(result.required("app_id").asText()).isEqualTo(app);
        assertThat(result.required("access_token").asText()).isEqualTo("private-worker-token");
        assertThat(result.required("expires_in").asLong()).isBetween(7190L, 7200L);
        var version = UUID.fromString(result.required("token_version").asText());
        var retry = json.writeValueAsString(Map.of("client_id", CLIENT, "rejected_version", version));
        var renewed = json.readTree(post(tls.denied, TOKEN, retry).body()).required("token_version");
        assertThat(renewed.asText()).isNotEqualTo(version.toString());
        assertThat(json.readTree(post(tls.other, TOKEN, retry).body()).required("token_version")).isEqualTo(renewed);
        verify(upstream, times(2)).fetch(any(), eq(Usage.BACKGROUND));
        assertThat(logs.getAll() + jdbc.queryForList("SELECT * FROM iam_audit_log")).doesNotContain(
                "private-worker-token", "mock-secret", version.toString(), retry);
    }

    @Test
    void rejectsExtraFieldsWrongTypesAndUnapprovedOrWrongProductClients() throws Exception {
        String prefix = request.substring(0, request.length() - 1);
        for (String body : new String[]{"{}", "[]", "{", request + "{}", "{\"client_id\":5}",
                prefix + ",\"client_id\":\"" + CLIENT + "\"}", prefix + ",\"force_refresh\":true}",
                prefix + ",\"rejected_version\":null}", prefix + ",\"rejected_version\":\"1-1-1-1-1\"}",
                prefix + ",\"app_id\":\"other\"}", prefix + ",\"product_code\":\"FORM\"}"}) {
            error(post(tls.other, TOKEN, body), 400, "INVALID_REQUEST");
        }
        String otherClient = ClientIds.newBusinessClientId();
        registerMini(otherClient, "wx-second-" + UUID.randomUUID());
        error(post(tls.other, TOKEN, request.replace(CLIENT, otherClient)), 403, "ACCESS_DENIED");
        String resolve = batch(UUID.randomUUID());
        error(post(tls.other, recipients, resolve.replace(CLIENT, otherClient)), 403, "ACCESS_DENIED");
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE product_code='FORM'");
        error(post(tls.other, TOKEN, request), 403, "ACCESS_DENIED");
        error(post(tls.other, recipients, resolve), 403, "ACCESS_DENIED");
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('OTHER','Other') ON CONFLICT DO NOTHING");
        jdbc.update("UPDATE iam_client_metadata SET product_id=(SELECT id FROM iam_product WHERE product_code='OTHER') WHERE wechat_app_id=?", app);
        error(post(tls.other, TOKEN, request), 403, "ACCESS_DENIED");
        error(post(tls.other, recipients, resolve), 403, "ACCESS_DENIED");
        verifyNoInteractions(upstream);
    }

    @Test
    void credentialFailureIsSanitized(CapturedOutput logs) throws Exception {
        when(upstream.fetch(any(), eq(Usage.BACKGROUND))).thenThrow(new IllegalStateException("private-upstream-url"));
        var result = post(tls.other, TOKEN, request);
        error(result, 503, "AUTH_STATE_UNAVAILABLE");
        assertThat(logs.getAll() + result.body()).doesNotContain("private-upstream-url", "mock-secret");
    }

    HttpResponse<String> post(HttpClient client, String path, String body, String... headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + port + path))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        if (headers.length > 0) request.headers(headers);
        var result = client.send(request.build(), HttpResponse.BodyHandlers.ofString());
        assertThat(result.headers().firstValue("Cache-Control")).contains("no-store");
        return result;
    }

    void error(HttpResponse<String> result, int status, String code) throws Exception {
        assertThat(result.statusCode()).isEqualTo(status);
        var body = json.readTree(result.body());
        assertThat(body.size()).isEqualTo(3);
        assertThat(body.required("code").asText()).isEqualTo(code);
        assertThat(UUID.fromString(body.required("request_id").asText())).isNotNull();
    }

    @Test
    void onlyWorkerCanReachBothOperationsAndRotationDoesNotResetQuota() throws Exception {
        for (String path : new String[]{TOKEN, recipients}) {
            error(post(tls.anonymous, path, "{}"), 401, "INVALID_CREDENTIALS");
            error(post(tls.service, path, "{}"), 403, "ACCESS_DENIED");
            error(post(tls.other, path, "{}", "Authorization", "Bearer user-at"), 400, "INVALID_REQUEST");
            error(post(tls.denied, path + "?force_refresh=true", "{}"), 400, "INVALID_REQUEST");
        }
        assertThat(redis.opsForValue().get(LIMIT + "WECHAT_TOKEN")).isEqualTo("2");
        assertThat(redis.opsForValue().get(LIMIT + "WECHAT_RECIPIENT")).isEqualTo("2");
        redis.opsForValue().set(LIMIT + "WECHAT_TOKEN", "500", java.time.Duration.ofSeconds(60));
        for (var worker : new HttpClient[]{tls.other, tls.denied}) {
            var result = post(worker, TOKEN, "{}");
            error(result, 429, "RATE_LIMITED");
            assertThat(result.headers().firstValue("Retry-After")).isPresent();
        }
        error(post(tls.other, recipients + "?x", "{}"), 400, "INVALID_REQUEST");
        redis.opsForValue().set(LIMIT + "WECHAT_RECIPIENT", "500", java.time.Duration.ofSeconds(60));
        error(post(tls.other, recipients, "{}"), 429, "RATE_LIMITED");
        assertThat(redis.hasKey("iam:limit:verify:store-worker")).isFalse();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE service_id='store-worker' AND action='WECHAT_TOKEN'
                AND tenant_id IS NULL AND target='FORM' AND summary='RATE_LIMITED'
                """, Integer.class)).isGreaterThanOrEqualTo(2);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE service_id='store-api' AND action='WECHAT_RECIPIENT'
                AND tenant_id=? AND target='FORM' AND summary='ACCESS_DENIED'
                """, Integer.class, tenant)).isOne();
    }

    private UUID member;
    private UUID account;
    private final String openid = "private-open-" + UUID.randomUUID();

    private void subscribe(UUID id) {
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name) VALUES (?,?,'Test')", id,
                "t" + id.toString().substring(0, 8));
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at)
                SELECT ?,id,now()-interval '1 hour' FROM iam_product WHERE product_code='FORM'
                """, id);
    }

    private void personal(String phone) {
        subscribe(tenant);
        account = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,display_name,account_type) VALUES (?,'Test','PERSONAL') RETURNING account_id
                """, UUID.class, phone);
        member = join(tenant);
    }

    private UUID join(UUID id) {
        return jdbc.queryForObject("""
                INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?) RETURNING id
                """, UUID.class, account, id);
    }

    private UUID bind() {
        return jdbc.queryForObject("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI',?,?) RETURNING id
                """, UUID.class, account, app, openid);
    }

    private String batch(UUID... ids) throws Exception {
        return json.writeValueAsString(Map.of("client_id", CLIENT, "membership_ids", ids));
    }

    private String consent(UUID id, String reference) throws Exception {
        return json.writeValueAsString(Map.of("client_id", CLIENT, "membership_ids", List.of(id),
                "consent_session_ref", reference));
    }

    private JsonNode items(String path, String request) throws Exception {
        var response = post(tls.other, path, request);
        assertThat(response.statusCode()).isEqualTo(200);
        var root = json.readTree(response.body());
        assertThat(root.size()).isEqualTo(2);
        assertThat(root.required("app_id").asText()).isEqualTo(app);
        return root.required("items");
    }

    private void unavailable(JsonNode item, UUID id) {
        assertThat(item).isEqualTo(json.createObjectNode().put("membership_id", id.toString()).put("status", "UNAVAILABLE"));
    }

    @Test
    void validatesClosedAndBoundedRecipientRequests() throws Exception {
        personal("13800009001");
        String valid = batch(member);
        var ids = java.util.stream.Stream.generate(UUID::randomUUID).limit(201).toArray(UUID[]::new);
        for (String bad : new String[]{request, batch(), batch(member, member), batch(ids), valid + "{}",
                valid.replace(member.toString(), "1-1-1-1-1"), valid.replace("[", "[true,"),
                consent(member, "A".repeat(64)), consent(member, "a".repeat(63)),
                consent(member, "a".repeat(64)).replace("[", "[\"" + UUID.randomUUID() + "\","),
                valid.replace("{", "{\"rejected_version\":\"" + member + "\","),
                valid.replace("{", "{\"membership_ids\":[\"" + member + "\"],")}) {
            error(post(tls.other, recipients, bad), 400, "INVALID_REQUEST");
        }
        error(post(tls.other, recipients.replace(tenant.toString(), "invalid"), valid), 400, "INVALID_REQUEST");
        error(post(tls.other, recipients, valid.replace(CLIENT, ClientIds.newBusinessClientId())), 403, "ACCESS_DENIED");
        assertThat(items(recipients, batch(java.util.Arrays.copyOf(ids, 200))).size()).isEqualTo(200);
    }

    @Test
    void deliveryNeedsCurrentBindingAndMembershipButNoSession() throws Exception {
        personal("13800009002");
        unavailable(items(recipients, batch(member)).get(0), member);
        var binding = bind();
        var other = UUID.randomUUID();
        subscribe(other);
        UUID foreign = join(other);
        UUID admin = jdbc.queryForObject("""
                WITH created AS (INSERT INTO iam_account(username,display_name,password_hash,account_type)
                    VALUES ('wx-admin','Admin','test','TENANT_ADMIN') RETURNING account_id)
                INSERT INTO iam_account_tenant(tenant_id,account_id,iam_role)
                SELECT ?,account_id,'TENANT_ADMIN' FROM created RETURNING id
                """, UUID.class, tenant);
        var mixed = items(recipients, batch(foreign, member, admin));
        assertThat(mixed.size()).isEqualTo(3);
        var found = new java.util.HashSet<UUID>();
        for (var item : mixed) {
            UUID id = UUID.fromString(item.required("membership_id").asText());
            found.add(id);
            if (id.equals(member)) {
                assertThat(item.size()).isEqualTo(4);
                assertThat(item.required("openid").asText()).isEqualTo(openid);
                assertThat(item.required("binding_id").asText()).isEqualTo(binding.toString());
                assertThat(item.required("status").asText()).isEqualTo("AVAILABLE");
            } else unavailable(item, id);
        }
        assertThat(found).containsExactlyInAnyOrder(member, foreign, admin);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
        unavailable(items(recipients, batch(member)).get(0), member);
        jdbc.update("UPDATE iam_account SET status='ACTIVE' WHERE account_id=?", account);
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?", member);
        unavailable(items(recipients, batch(member)).get(0), member);
        jdbc.update("UPDATE iam_account_tenant SET status='REMOVED',removed_at=now() WHERE id=?", member);
        var next = join(tenant);
        unavailable(items(recipients, batch(member)).get(0), member);
        assertThat(items(recipients, batch(next)).get(0).required("status").asText()).isEqualTo("AVAILABLE");
        verifyNoInteractions(upstream);
    }

    @Test
    void guardsAndDatabaseFailureAbortWholeBatchBeforeDisclosure() throws Exception {
        personal("13800009003");
        bind();
        var body = batch(member, UUID.randomUUID());
        for (String key : List.of("iam:account:ver:" + account, "iam:tenant:" + tenant,
                "iam:membership:" + account + ":" + tenant + ":" + member, "iam:entitlement:" + tenant + ":FORM")) {
            jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())", key);
            error(post(tls.other, recipients, body), 503, "AUTH_STATE_UNAVAILABLE");
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        }
        jdbc.execute("ALTER TABLE iam_external_identity RENAME TO unavailable_identity");
        try {
            error(post(tls.other, recipients, body), 503, "AUTH_STATE_UNAVAILABLE");
        } finally {
            jdbc.execute("ALTER TABLE unavailable_identity RENAME TO iam_external_identity");
        }
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", tenant);
        error(post(tls.other, recipients, body), 403, "PRODUCT_NOT_SUBSCRIBED");
    }

    @Test
    void consentFollowsLoginSnapshotAndCannotFollowRebinding(CapturedOutput logs) throws Exception {
        personal("13800009004");
        when(exchange.openid(any(), eq("login-code"))).thenReturn(openid);
        when(phones.verify(any(), eq("phone-code"))).thenReturn("13800009004");
        String login = json.writeValueAsString(Map.of("client_id", CLIENT, "code", "login-code"));
        var unbound = post(tls.anonymous, "/api/auth/wechat/login", login);
        assertThat(unbound.statusCode()).isEqualTo(409);
        var ticket = json.readTree(unbound.body()).required("binding_ticket").asText();
        var first = post(tls.anonymous, "/api/auth/wechat/bind", json.writeValueAsString(Map.of(
                "binding_ticket", ticket, "phone_code", "phone-code")));
        assertThat(first.statusCode()).isEqualTo(200);
        var tokens = json.readTree(first.body());
        var at = tokens.required("access_token").asText();
        var sid = verifier.verify(at, "FORM").sid();
        var reference = SessionDigest.hash(sid.toString());
        var body = consent(member, reference);
        var item = items(recipients, body).get(0);
        assertThat(item.size()).isEqualTo(3);
        assertThat(item.has("openid")).isFalse();
        assertThat(item.required("status").asText()).isEqualTo("AVAILABLE");
        UUID binding = UUID.fromString(item.required("binding_id").asText());
        assertThat(first.body()).doesNotContain(openid, "binding_id", reference);
        unavailable(items(recipients, consent(member, "0".repeat(64))).get(0), member);
        var other = UUID.randomUUID();
        subscribe(other);
        var target = join(other);
        var path = recipients.replace(tenant.toString(), other.toString());
        unavailable(items(path, consent(target, reference)).get(0), target);
        var switched = post(tls.anonymous, "/api/auth/switch-tenant",
                json.writeValueAsString(Map.of("target_tenant_id", other)), "Authorization", "Bearer " + at);
        assertThat(switched.statusCode()).isEqualTo(200);
        var next = verifier.verify(json.readTree(switched.body()).required("access_token").asText(), "FORM").sid();
        var nextBody = consent(target, SessionDigest.hash(next.toString()));
        assertThat(items(path, nextBody).get(0).required("binding_id").asText()).isEqualTo(binding.toString());

        var now = java.time.OffsetDateTime.now(clock);
        var plan = jdbc.queryForList("EXPLAIN (ANALYZE, COSTS OFF) " + WechatRecipients.SESSION,
                String.class, member, tenant, account, CLIENT, "FORM", binding, now, now, reference);
        assertThat(String.join(" ", plan)).contains("CTE Scan on candidates", "Index").doesNotContain("Seq Scan on iam_refresh_session");
        jdbc.update("""
                UPDATE iam_refresh_session SET created_at=now()-interval '2 hours',idle_expires_at=now()-interval '1 hour'
                WHERE session_id=?
                """, sid);
        unavailable(items(recipients, body).get(0), member);
        jdbc.update("UPDATE iam_refresh_session SET idle_expires_at=absolute_expires_at,membership_version=2 WHERE session_id=?", sid);
        unavailable(items(recipients, body).get(0), member);
        jdbc.update("UPDATE iam_refresh_session SET membership_version=1,wechat_binding_id=NULL WHERE session_id=?", sid);
        unavailable(items(recipients, body).get(0), member);
        jdbc.update("UPDATE iam_refresh_session SET wechat_binding_id=? WHERE session_id=?", binding, sid);
        jdbc.update("DELETE FROM iam_external_identity WHERE id=?", binding);
        var replacement = bind();
        assertThat(replacement).isNotEqualTo(binding);
        unavailable(items(recipients, body).get(0), member);
        unavailable(items(path, nextBody).get(0), target);
        var again = post(tls.anonymous, "/api/auth/wechat/login", login);
        var fresh = verifier.verify(json.readTree(again.body()).required("access_token").asText(), "FORM");
        var newBody = consent(target, SessionDigest.hash(fresh.sid().toString()));
        assertThat(items(path, newBody).get(0).required("binding_id").asText()).isEqualTo(replacement.toString());
        jdbc.update("UPDATE iam_refresh_session SET status='REVOKED',revoked_at=now() WHERE session_id=?", fresh.sid());
        unavailable(items(path, newBody).get(0), target);
        assertThat(items(path, batch(target)).get(0).required("openid").asText()).isEqualTo(openid);
        assertThat(logs.getAll() + jdbc.queryForList("SELECT * FROM iam_audit_log"))
                .doesNotContain(reference, openid, body, newBody, ticket, at);
    }

    @Autowired HikariDataSource pool;
    @Autowired MeterRegistry metrics;
    @Autowired ServletWebServerApplicationContext server;

    @Test
    void phoneBaselineAndMixedPeak(CapturedOutput logs) throws Exception {
        String phone = "13800009005";
        personal(phone);
        // 真实 HTTP 签发，微信传输由替身接管。每次首绑使用独立微信身份。
        var mock = new MockWechatServer();
        mock.token(app);
        for (int i = 0; i < 205; i++) mock.number(app, phone, "phone-" + i);
        when(exchange.openid(any(), any())).thenAnswer(call -> openid + call.getArgument(1));
        when(upstream.fetch(any(), any())).thenAnswer(call -> mock.tokens.fetch(call.getArgument(0), call.getArgument(1)));
        var phoneTimes = new ArrayList<Long>();
        doAnswer(call -> {
            long started = System.nanoTime();
            var result = mock.phones.verify(call.getArgument(0), call.getArgument(1));
            phoneTimes.add(System.nanoTime() - started);
            return result;
        }).when(phones).verify(any(), anyString());

        for (int i = 0; i < 5; i++) timedBind(i);
        phoneTimes.clear();
        for (int phase = 0; phase < 2; phase++) {
            var stats = new Peak();
            var running = new AtomicBoolean(true);
            var binds = new ArrayList<Long>();
            var background = new ArrayList<Future<List<Long>>>();
            try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
                var sampler = workers.submit(() -> {
                    while (running.get()) {
                        stats.sample();
                        Thread.sleep(2);
                    }
                    return true;
                });
                if (phase == 1) {
                    var body = batch(member);
                    background.add(workers.submit(() -> messageBurst(TOKEN, request)));
                    background.add(workers.submit(() -> messageBurst(recipients, body)));
                }
                try {
                    for (int i = 0; i < 100; i++) binds.add(timedBind(5 + phase * 100 + i));
                    for (var batch : background) assertThat(batch.get(30, TimeUnit.SECONDS)).hasSize(200);
                } finally {
                    running.set(false);
                }
                sampler.get();
            }
            assertThat(phoneTimes).hasSize(100);
            System.out.printf("IW4 mixed=%b n=100 phone=%s bind=%s busy=%d activeDB=%d pendingDB=%d token=%d recipient=%d%n",
                    phase == 1, percentiles(phoneTimes), percentiles(binds), stats.busy, stats.active, stats.pending,
                    stats.token, stats.recipient);
            if (phase == 1) {
                System.out.printf("IW4 n=200 token=%s recipient=%s%n",
                        percentiles(background.getFirst().get()), percentiles(background.getLast().get()));
            }
            assertThat(binds.get(98)).isLessThan(TimeUnit.SECONDS.toNanos(3));
            assertThat(stats.busy).isLessThan(stats.protocol.getMaxThreads());
            assertThat(stats.active).isLessThan(pool.getMaximumPoolSize());
            assertThat(stats.token).isLessThanOrEqualTo(2);
            assertThat(stats.recipient).isLessThanOrEqualTo(2);
            phoneTimes.clear();
        }
        verify(upstream, times(1)).fetch(any(), any());
        mock.verify();
        assertThat(logs.getAll() + jdbc.queryForList("SELECT * FROM iam_audit_log WHERE action LIKE 'WECHAT_%'")
                + metrics.getMeters().stream().map(meter -> meter.getId().toString()).toList())
                .doesNotContain("mock-token", "mock-secret", phone, openid, "access_token=", "phone-204");
    }

    private String percentiles(List<Long> samples) {
        samples.sort(Long::compare);
        int n = samples.size();
        return String.format(java.util.Locale.ROOT, "%.2f/%.2fms", samples.get(n * 95 / 100 - 1) / 1e6,
                samples.get(n * 99 / 100 - 1) / 1e6);
    }

    private long timedBind(int index) throws Exception {
        jdbc.update("DELETE FROM iam_external_identity WHERE account_id=?", account);
        var login = post(tls.anonymous, "/api/auth/wechat/login",
                json.writeValueAsString(Map.of("client_id", CLIENT, "code", "code-" + index)));
        assertThat(login.statusCode()).isEqualTo(409);
        var ticket = json.readTree(login.body()).required("binding_ticket").asText();
        String body = json.writeValueAsString(Map.of("binding_ticket", ticket, "phone_code", "phone-" + index));
        long start = System.nanoTime();
        var result = post(tls.anonymous, "/api/auth/wechat/bind", body);
        long elapsed = System.nanoTime() - start;
        assertThat(result.statusCode()).isEqualTo(200);
        return elapsed;
    }

    private List<Long> messageBurst(String path, String body) throws Exception {
        var times = new ArrayList<Long>();
        for (int i = 0; i < 200; i++) {
            long start = System.nanoTime();
            var result = post(tls.other, path, body);
            times.add(System.nanoTime() - start);
            assertThat(result.statusCode()).isEqualTo(200);
        }
        return times;
    }

    private final class Peak {
        final AbstractProtocol<?> protocol = (AbstractProtocol<?>) ((TomcatWebServer) server.getWebServer())
                .getTomcat().getConnector().getProtocolHandler();
        int busy, active, pending, token, recipient;

        void sample() {
            busy = Math.max(busy, ((ThreadPoolExecutor) protocol.getExecutor()).getActiveCount());
            active = Math.max(active, pool.getHikariPoolMXBean().getActiveConnections());
            pending = Math.max(pending, pool.getHikariPoolMXBean().getThreadsAwaitingConnection());
            token = Math.max(token, activeWorkers("token"));
            recipient = Math.max(recipient, activeWorkers("recipient"));
        }

        private int activeWorkers(String operation) {
            return (int) metrics.get("iam.wechat.internal.active").tag("operation", operation).gauge().value();
        }
    }
}
