package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.client.ClientService;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountService;
import com.iam.identity.MockWechatServer;
import com.iam.identity.WechatCodeExchange;
import com.iam.identity.WechatPhoneVerifyProvider;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import com.iam.identity.WechatStableTokenClient.Usage;
import com.iam.identity.WechatPhoneVerifyProvider.PhoneContext;
import com.iam.identity.WechatStableTokenClient;
import com.iam.support.PlatformSessions;
import com.iam.token.AccessTokenVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.iam.support.Memberships.current;
import static org.assertj.core.api.Assertions.*;
import static org.awaitility.Awaitility.await;
import static org.mockito.Mockito.*;

@ExtendWith(OutputCaptureExtension.class)
class WechatLoginIT extends WebAuthFixture {
    @MockitoBean WechatCodeExchange exchange;
    @MockitoBean WechatPhoneVerifyProvider phones;
    @MockitoBean WechatStableTokenClient stableTokens;
    @Autowired ClientService clients;
    @Autowired WechatRegistrations registrations;
    @Autowired WechatAccessTokens shared;
    @Autowired AccessTokenVerifier verifier;
    @Autowired AccountService accounts;
    @Autowired PlatformTransactionManager manager;
    final String appId = "wx" + UUID.randomUUID();
    final String openid = "openid-" + UUID.randomUUID();
    final MiniApp app = new MiniApp(appId, "mock-secret");
    String clientId;

    private static PhoneContext forApp(MiniApp expected) {
        return argThat(context -> context != null && expected.appId().equals(context.appId()));
    }

    @BeforeEach
    void mini() {
        product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','填报')
                ON CONFLICT (product_code) DO UPDATE SET status='ACTIVE' RETURNING id
                """, UUID.class);
        jdbc.update("UPDATE iam_client_metadata SET product_id=? WHERE registered_client_id=?", product, web.getId());
        clientId = registerMini("填报", product, app);
        when(exchange.openid(app, "login-code")).thenReturn(openid);
        when(phones.verify(forApp(app), eq("phone-code"))).thenReturn(phone);
    }

    private String registerMini(String name, UUID productId, MiniApp mini) {
        var actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        var body = json.createObjectNode().put("client_name", name).put("product_id", productId.toString())
                .put("client_type", "WECHAT_MINI").put("wechat_app_id", mini.appId())
                .put("wechat_app_secret", mini.appSecret());
        return clients.register(actor, body).client().clientId();
    }

    HttpResponse<String> send(String path, Object body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/" + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body))).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> loginMini() throws Exception {
        return send("wechat/login", Map.of("client_id", clientId, "code", "login-code"));
    }

    void bound() {
        jdbc.update("INSERT INTO iam_external_identity(account_id,provider,app_id,openid) VALUES (?,'WECHAT_MINI',?,?)",
                account, appId, openid);
    }

    void noSession() {
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
    }

    void error(HttpResponse<String> response, int status, String code) throws Exception {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        var body = json.readTree(response.body());
        assertThat(body.path("code").asText()).isEqualTo(code);
        assertThat(body.path("request_id").asText()).isNotBlank();
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(response.body()).doesNotContain(openid, "mock-secret", "login-code");
    }

    @Test
    void unboundReturnsOnlyTicketAndNoSession() throws Exception {
        var response = loginMini();
        error(response, 409, "UNBOUND_EXTERNAL_IDENTITY");
        var body = json.readTree(response.body());
        assertThat(body.size()).isEqualTo(5);
        assertThat(body.path("expires_in").asInt()).isEqualTo(300);
        assertThat(body.path("binding_ticket").asText()).hasSize(43);
        noSession();
        assertThat(jdbc.queryForList("SELECT action FROM iam_audit_log WHERE request_id=?", String.class,
                body.get("request_id").asText())).containsExactly("WECHAT_LOGIN");
    }

    @Test
    void strictRequestAndClientTypeBeforeCodeExchange() throws Exception {
        for (var extra : new String[]{"phone", "openid", "unionid", "product_id", "product_code", "tenant_id"}) {
            error(send("wechat/login", Map.of("client_id", clientId, "code", "login-code", extra, "forged")), 400, "INVALID_REQUEST");
        }
        error(send("wechat/login", Map.of("client_id", web.getClientId(), "code", "login-code")), 403, "ACCESS_DENIED");
        verifyNoInteractions(exchange);
        noSession();
    }

    @Test
    void rejectsMappingChangedDuringExchange() throws Exception {
        bound();
        tenant("MEMBER", 0);
        when(exchange.openid(app, "login-code")).thenAnswer(invocation -> {
            jdbc.update("UPDATE iam_client_metadata SET wechat_app_secret_key_version=2 WHERE wechat_app_id=?", appId);
            return openid;
        });
        error(loginMini(), 401, "INVALID_CREDENTIALS");
        noSession();
    }

    @Test
    void ipLimitBeforeExternalCall() throws Exception {
        when(exchange.openid(app, "bad")).thenThrow(new BusinessException(ErrorCode.INVALID_CREDENTIALS));
        for (int i = 0; i < 6; i++) {
            error(send("wechat/login", Map.of("client_id", clientId, "code", "bad")), 401, "INVALID_CREDENTIALS");
        }
        var denied = loginMini();
        error(denied, 429, "RATE_LIMITED");
        assertThat(denied.headers().firstValue("Retry-After")).isPresent();
        verify(exchange, never()).openid(app, "login-code");
    }

    @Test
    void boundPasswordlessAccountSeesOnlyItsPasswordStatus() throws Exception {
        bound();
        tenant("MEMBER", 0);
        jdbc.update("UPDATE iam_account SET password_hash=NULL WHERE account_id=?", account);
        var tokens = json.readTree(loginMini().body());
        String at = tokens.get("access_token").asText();
        var me = get("/api/iam/me", at, null);
        assertThat(me.statusCode()).isEqualTo(200);
        assertThat(me.body()).doesNotContain("password_hash", phone);
        var status = json.readTree(me.body()).get("password_set");
        assertThat(status.isBoolean()).isTrue();
        assertThat(status.booleanValue()).isFalse();
        assertThat(bearerPost("/api/auth/change-password", at, json.writeValueAsString(Map.of(
                "old_password", password, "new_password", "OtherPass123!"))).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("""
                SELECT password_hash IS NULL AND NOT must_change_password AND account_token_version=1
                FROM iam_account WHERE account_id=?
                """, Boolean.class, account)).isTrue();
        assertThat(get("/api/iam/me", at, null).statusCode()).isEqualTo(200);
    }

    @Test
    void boundLoginSharesBusinessSelectionAndFallback() throws Exception {
        bound();
        error(loginMini(), 403, "NO_AVAILABLE_TENANT");
        noSession();
        var first = tenant("MEMBER", 0);
        var second = tenant("MEMBER", 1);
        var response = loginMini();
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        var body = json.readTree(response.body());
        assertThat(body.size()).isEqualTo(8);
        var relation = current(jdbc, account, UUID.fromString(body.path("tenant_id").asText()));
        assertThat(body.path("membership_id").asText()).isEqualTo(relation.id().toString());
        assertThat(body.path("membership_version").asLong()).isEqualTo(relation.version());
        assertThat(verifier.verify(body.get("access_token").asText(), "FORM").membership()).isEqualTo(relation.id());
        assertThat(body.path("tenant_fallback").booleanValue()).isFalse();
        assertThat(body.path("tenant_id").asText()).isEqualTo(first.toString());
        var claims = verifier.verify(body.get("access_token").asText(), "FORM");
        assertThat(claims.actor()).isEqualTo(account);
        assertThat(claims.clientId()).isEqualTo(clientId);
        assertThat(claims.clientType()).isEqualTo("WECHAT_MINI");
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", UUID.class, account)).isEqualTo(first);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND tenant_id=? AND action='WECHAT_LOGIN' AND result='SUCCESS'",
                Integer.class, account, first)).isOne();
        assertThat(switchTenant(businessSession(first).accessToken().getTokenValue(), second).statusCode()).isEqualTo(200);
        assertThat(json.readTree(loginMini().body()).path("tenant_id").asText()).isEqualTo(second.toString());
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE tenant_id=?", second);
        var fallback = json.readTree(loginMini().body());
        assertThat(fallback.path("tenant_fallback").booleanValue()).isTrue();
        assertThat(fallback.path("tenant_id").asText()).isEqualTo(first.toString());
    }

    String ticket() throws Exception {
        return ticketFrom(loginMini());
    }

    private String ticketFrom(HttpResponse<String> response) throws Exception {
        error(response, 409, "UNBOUND_EXTERNAL_IDENTITY");
        return json.readTree(response.body()).get("binding_ticket").asText();
    }

    HttpResponse<String> bind(String ticket) throws Exception {
        return send("wechat/bind", Map.of("binding_ticket", ticket, "phone_code", "phone-code"));
    }

    int bindings() {
        return jdbc.queryForObject("SELECT count(*) FROM iam_external_identity WHERE account_id=?", Integer.class, account);
    }

    @Test
    void firstBindingThenLoginNeverReusesPhoneOrTicket(CapturedOutput logs) throws Exception {
        var tenant = tenant("MEMBER", 0);
        String ticket = ticket();
        for (String field : new String[]{"client_id", "phone", "openid", "unionid", "app_id", "product_id", "product_code"}) {
            error(send("wechat/bind", Map.of("binding_ticket", ticket, "phone_code", "phone-code", field, "forged")),
                    400, "INVALID_REQUEST");
        }
        verifyNoInteractions(phones);
        var response = bind(ticket);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        var body = json.readTree(response.body());
        assertThat(body.size()).isEqualTo(8);
        var relation = current(jdbc, account, UUID.fromString(body.path("tenant_id").asText()));
        assertThat(body.path("membership_id").asText()).isEqualTo(relation.id().toString());
        assertThat(body.path("membership_version").asLong()).isEqualTo(relation.version());
        assertThat(verifier.verify(body.get("access_token").asText(), "FORM").membership()).isEqualTo(relation.id());
        assertThat(body.path("tenant_id").asText()).isEqualTo(tenant.toString());
        assertThat(body.get("tenant_fallback").booleanValue()).isFalse();
        assertThat(verifier.verify(body.get("access_token").asText(), "FORM").actor()).isEqualTo(account);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        error(bind(ticket), 401, "INVALID_CREDENTIALS");
        assertThat(loginMini().statusCode()).isEqualTo(200);
        verify(phones, times(1)).verify(forApp(app), eq("phone-code"));
        assertThat(bindings()).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_external_identity WHERE account_id=? AND provider='WECHAT_MINI'
                AND app_id=? AND openid=? AND unionid IS NULL
                """, Integer.class, account, appId, openid)).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND tenant_id=? AND action='WECHAT_BIND' AND result='SUCCESS'
                """, Integer.class, account, tenant)).isOne();
        assertThat(logs.getAll() + jdbc.queryForList("SELECT * FROM iam_audit_log"))
                .doesNotContain(phone, openid, "phone-code", "login-code", "mock-secret", ticket,
                        body.get("access_token").asText(), body.get("refresh_token").asText());
    }

    @Test
    void samePhoneBindsEachAppIndependentlyAndUnbindingDoesNotAffectOtherApps() throws Exception {
        var formTenant = tenant("MEMBER", 0);
        var posTenant = tenant("MEMBER", 1);
        var form = json.readTree(bind(ticket()).body());
        assertThat(form.path("tenant_id").asText()).isEqualTo(formTenant.toString());
        assertThat(verifier.verify(form.get("access_token").asText(), "FORM").actor()).isEqualTo(account);

        var pos = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('POS','收银') RETURNING id
                """, UUID.class);
        var posApp = new MiniApp("wx" + UUID.randomUUID(), "mock-pos-secret");
        String posId = registerMini("收银", pos, posApp);
        var posLogin = Map.of("client_id", posId, "code", "pos-login-code");
        // 即使两个 AppID 下的 openid 字符串相同，也不能复用另一小程序的绑定。
        when(exchange.openid(posApp, "pos-login-code")).thenReturn(openid);
        when(phones.verify(forApp(posApp), eq("first-phone-code"))).thenReturn(phone);
        var firstTicket = ticketFrom(send("wechat/login", posLogin));
        error(send("wechat/bind", Map.of("binding_ticket", firstTicket, "phone_code", "first-phone-code")),
                403, "NO_AVAILABLE_TENANT");
        assertThat(bindings()).isOne();

        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,?)
                """, posTenant, pos, Timestamp.from(clock.instant().minusSeconds(30)));
        when(phones.verify(forApp(posApp), eq("pos-phone-code"))).thenReturn(phone);
        var secondTicket = ticketFrom(send("wechat/login", posLogin));
        var bound = send("wechat/bind", Map.of("binding_ticket", secondTicket, "phone_code", "pos-phone-code"));
        assertThat(bound.statusCode()).as(bound.body()).isEqualTo(200);
        var tokens = json.readTree(bound.body());
        var claims = verifier.verify(tokens.get("access_token").asText(), "POS");
        assertThat(claims.actor()).isEqualTo(account);
        assertThat(claims.clientId()).isEqualTo(posId);
        assertThat(claims.tenant()).isEqualTo(posTenant);
        assertThat(jdbc.queryForList("""
                SELECT app_id FROM iam_external_identity WHERE account_id=? AND openid=? AND unionid IS NULL
                """, String.class, account, openid)).containsExactlyInAnyOrder(appId, posApp.appId());
        assertThat(jdbc.queryForList("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", UUID.class, account))
                .containsExactlyInAnyOrder(formTenant, posTenant);

        assertThat(switchTenant(tokens.get("access_token").asText(), formTenant).statusCode()).isEqualTo(403);
        assertThat(send("wechat/login", posLogin).statusCode()).isEqualTo(200);
        assertThat(json.readTree(loginMini().body()).path("tenant_id").asText()).isEqualTo(formTenant.toString());

        var identity = jdbc.queryForObject("SELECT id FROM iam_external_identity WHERE account_id=? AND app_id=?",
                UUID.class, account, posApp.appId());
        accounts.unbind(PlatformSessions.bootstrap(jdbc), account, identity);
        error(send("wechat/login", posLogin), 409, "UNBOUND_EXTERNAL_IDENTITY");
        assertThat(loginMini().statusCode()).isEqualTo(200);
        verify(phones).verify(forApp(app), eq("phone-code"));
        verify(phones).verify(forApp(posApp), eq("pos-phone-code"));
    }

    @Test
    void disablingFormKeepsOtherProductLoginAndRefreshAvailableInSameTenant() throws Exception {
        var admin = independentPlatformToken();
        var tenant = tenant("MEMBER", 0);
        bound();
        var training = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('TRAINING','培训') RETURNING id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,?)",
                tenant, training, Timestamp.from(clock.instant().minusSeconds(30)));
        var trainingApp = new MiniApp("wx" + UUID.randomUUID(), "mock-training-secret");
        String trainingId = registerMini("培训", training, trainingApp);
        var login = Map.of("client_id", trainingId, "code", "training-login-code");
        when(exchange.openid(trainingApp, "training-login-code")).thenReturn("training-openid");
        when(phones.verify(forApp(trainingApp), eq("training-phone-code"))).thenReturn(phone);
        var ticket = ticketFrom(send("wechat/login", login));
        var result = send("wechat/bind", Map.of("binding_ticket", ticket, "phone_code", "training-phone-code"));
        assertThat(result.statusCode()).as(result.body()).isEqualTo(200);
        var tokens = json.readTree(result.body());
        var claims = verifier.verify(tokens.get("access_token").asText(), "TRAINING");
        assertThat(claims.actor()).isEqualTo(account);
        String raw = tokens.get("refresh_token").asText();
        error(refreshMini(raw), 401, "INVALID_TOKEN");

        changeAvailability(admin, null, "DISABLED");
        try {
            error(loginMini(), 403, "ACCESS_DENIED");
            assertThat(send("wechat/login", login).statusCode()).isEqualTo(200);
            var rotated = send("refresh", Map.of("client_id", trainingId, "refresh_token", raw));
            assertThat(rotated.statusCode()).as(rotated.body()).isEqualTo(200);
            var access = json.readTree(rotated.body()).get("access_token").asText();
            assertThat(verifier.verify(access, "TRAINING").sid()).isEqualTo(claims.sid());
        } finally {
            changeAvailability(admin, null, "ACTIVE");
        }
    }

    @Test
    void phoneMustBelongToExistingPersonalAccountAndTicketStaysConsumed() throws Exception {
        var before = jdbc.queryForObject("SELECT count(*) FROM iam_account", Integer.class);
        when(phones.verify(forApp(app), eq("phone-code"))).thenReturn("13999999999");
        var ticket = ticket();
        var response = bind(ticket);
        error(response, 403, "ACCESS_DENIED");
        assertThat(response.body()).contains("联系租户管理员邀请您加入企业");
        error(bind(ticket), 401, "INVALID_CREDENTIALS");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account", Integer.class)).isEqualTo(before);
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void noTenantOrDisabledAccountDoesNotLeavePartialBinding() throws Exception {
        error(bind(ticket()), 403, "NO_AVAILABLE_TENANT");
        tenant("MEMBER", 0);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
        error(bind(ticket()), 401, "ACCOUNT_DISABLED");
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void replacingSecretImmediatelyInvalidatesTicketAndUsesNewCredential() throws Exception {
        String previous = ticket();
        var actor = jdbc.queryForObject("SELECT account_id FROM iam_account WHERE platform_role='PLATFORM_SUPER_ADMIN'",
                UUID.class);
        var replacement = new MiniApp(appId, "mock-replacement");
        clients.configure(actor, clientId, json.createObjectNode().put("wechat_app_id", appId)
                .put("wechat_app_secret", replacement.appSecret()));
        error(bind(previous), 401, "INVALID_CREDENTIALS");
        verifyNoInteractions(phones);
        when(exchange.openid(replacement, "login-code")).thenReturn(openid);
        assertThat(ticket()).isNotEqualTo(previous);
        verify(exchange).openid(replacement, "login-code");
    }

    @Test
    void damagedCredentialFailsBeforeWechatCall() throws Exception {
        jdbc.update("UPDATE iam_client_metadata SET wechat_app_secret_ciphertext=repeat('x',40) WHERE wechat_app_id=?", appId);
        error(loginMini(), 503, "AUTH_STATE_UNAVAILABLE");
        verifyNoInteractions(exchange, phones);
        noSession();
    }

    @Test
    void registrationChangeBeforePhoneCheckStopsRequestAndConsumesTicket() throws Exception {
        var ticket = ticket();
        jdbc.update("UPDATE iam_client_metadata SET wechat_app_id='changed' WHERE wechat_app_id=?", appId);
        error(bind(ticket), 401, "INVALID_CREDENTIALS");
        error(bind(ticket), 401, "INVALID_CREDENTIALS");
        verifyNoInteractions(phones);
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void registrationChangeDuringPhoneCheckFailsInsideIssuance() throws Exception {
        tenant("MEMBER", 0);
        when(phones.verify(forApp(app), eq("phone-code"))).thenAnswer(invocation -> {
            jdbc.update("UPDATE iam_client_metadata SET wechat_app_secret_key_version=2 WHERE wechat_app_id=?", appId);
            return phone;
        });
        error(bind(ticket()), 401, "INVALID_CREDENTIALS");
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void existingWechatOwnerCannotBeReplaced() throws Exception {
        var ticket = ticket();
        var other = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                VALUES ('13600000001','test','other','PERSONAL') RETURNING account_id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_external_identity(account_id,provider,app_id,openid) VALUES (?,'WECHAT_MINI',?,?)",
                other, appId, openid);
        error(bind(ticket), 409, "IDENTITY_CONFLICT");
        assertThat(jdbc.queryForObject("SELECT account_id FROM iam_external_identity WHERE app_id=?", UUID.class, appId))
                .isEqualTo(other);
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void conflictAnd429AlertsAreMergedWithoutSensitiveData(CapturedOutput logs) throws Exception {
        jdbc.update("INSERT INTO iam_external_identity(account_id,provider,app_id,openid) VALUES (?,'WECHAT_MINI',?,'other')",
                account, appId);
        for (int i = 1; i <= 9; i++) {
            var response = bind(ticket());
            if (i <= 5) {
                error(response, 409, "IDENTITY_CONFLICT");
                assertThat(response.body()).doesNotContain("binding_ticket");
            } else {
                error(response, 429, "RATE_LIMITED");
                assertThat(response.headers().firstValue("Retry-After")).isPresent();
            }
            String id = json.readTree(response.body()).get("request_id").asText();
            if (i == 3) assertThat(logs.getAll()).contains("rule=IDENTITY_CONFLICT threshold=3 windowSeconds=600 request_id=" + id);
            if (i == 8) assertThat(logs.getAll()).contains("rule=REPEATED_429 threshold=3 windowSeconds=300 request_id=" + id);
            assertThat(jdbc.queryForList("SELECT summary FROM iam_audit_log WHERE request_id=? AND action='WECHAT_BIND'",
                    String.class, id)).containsExactly(i <= 5 ? "IDENTITY_CONFLICT" : "RATE_LIMITED");
        }
        verify(phones, times(5)).verify(forApp(app), eq("phone-code"));
        assertThat(logs.getAll()).containsOnlyOnce("action=WECHAT_BIND rule=IDENTITY_CONFLICT")
                .containsOnlyOnce("action=WECHAT_BIND rule=REPEATED_429").doesNotContain(appId, openid, phone);
        assertThat(redis.keys("iam:limit:*").toString() + redis.keys("iam:alert:*")).doesNotContain(appId, openid);
        assertThat(bindings()).isOne();
        noSession();
    }

    @Test
    void superAdminCannotAcquireWechatBinding() throws Exception {
        tenant("MEMBER", 0);
        var ticket = ticket();
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_SUPER_ADMIN' WHERE account_id=?", account);
        try {
            error(bind(ticket), 403, "FORBIDDEN_ADMIN_SCOPE");
            error(bind(ticket), 401, "INVALID_CREDENTIALS");
            assertThat(bindings()).isZero();
            noSession();
        } finally {
            jdbc.update("UPDATE iam_account SET platform_role=NULL WHERE account_id=?", account);
        }
    }

    @Test
    void loginWaitsForAccountBeforeLockingIdentity() throws Exception {
        bound();
        tenant("MEMBER", 0);
        var operator = PlatformSessions.bootstrap(jdbc);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var pending = new TransactionTemplate(manager).execute(tx -> {
                jdbc.queryForObject("SELECT account_id FROM iam_account WHERE account_id=? FOR UPDATE", UUID.class, account);
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var response = worker.submit(this::loginMini);
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                // 解绑已持有账号锁，登录此时不应占用身份行。用 NOWAIT 直接检查，避免等待死锁检测。
                var identity = jdbc.queryForObject("""
                        SELECT id FROM iam_external_identity WHERE account_id=? AND app_id=? FOR UPDATE NOWAIT
                        """, UUID.class, account, appId);
                accounts.unbind(operator, account, identity);
                return response;
            });
            error(pending.get(15, TimeUnit.SECONDS), 401, "INVALID_CREDENTIALS");
        }
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void concurrentBindingsCannotCreateTwoIdentitiesOrSessions() throws Exception {
        tenant("MEMBER", 0);
        var first = ticket();
        when(exchange.openid(app, "login-code")).thenReturn("second-" + openid);
        var second = ticket();
        try (var executor = Executors.newFixedThreadPool(2)) {
            var a = executor.submit(() -> bind(first).statusCode());
            var b = executor.submit(() -> bind(second).statusCode());
            assertThat(java.util.List.of(a.get(10, TimeUnit.SECONDS), b.get(10, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 409);
        }
        assertThat(bindings()).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isOne();
    }

    @Test
    void failureWritingPreferenceRollsBackBindingAndTokens() throws Exception {
        tenant("MEMBER", 0);
        String ticket = ticket();
        jdbc.execute("ALTER TABLE iam_recent_tenant ADD CONSTRAINT reject_test_preference CHECK (account_id <> '" + account + "')");
        try {
            error(bind(ticket), 503, "AUTH_STATE_UNAVAILABLE");
            error(bind(ticket), 401, "INVALID_CREDENTIALS");
            assertThat(bindings()).isZero();
            noSession();
        } finally {
            jdbc.execute("ALTER TABLE iam_recent_tenant DROP CONSTRAINT reject_test_preference");
        }
    }

    HttpResponse<String> refreshMini(String raw) throws Exception {
        return send("refresh", Map.of("client_id", clientId, "refresh_token", raw));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void rebindCannotChangeSnapshotOnRefreshOrSwitch(boolean legacy) throws Exception {
        tenant("MEMBER", 0);
        var target = tenant("MEMBER", 1);
        var original = json.readTree(bind(ticket()).body());
        var sid = verifier.verify(original.get("access_token").asText(), "FORM").sid();
        var first = bindingId();
        assertThat(snapshot(sid)).isEqualTo(first);
        if (legacy) jdbc.update("UPDATE iam_refresh_session SET wechat_binding_id=NULL WHERE session_id=?", sid);

        accounts.unbind(PlatformSessions.bootstrap(jdbc), account, first);
        var replacement = bind(ticket());
        assertThat(replacement.statusCode()).isEqualTo(200);
        var second = bindingId();
        assertThat(second).isNotEqualTo(first);
        var again = json.readTree(loginMini().body());
        assertThat(snapshot(verifier.verify(again.get("access_token").asText(), "FORM").sid())).isEqualTo(second);

        var rotated = refreshMini(original.get("refresh_token").asText());
        assertThat(rotated.statusCode()).isEqualTo(200);
        var switched = switchTenant(json.readTree(rotated.body()).get("access_token").asText(), target);
        assertThat(switched.statusCode()).isEqualTo(200);
        UUID expected = legacy ? null : first;
        assertThat(snapshot(sid)).isEqualTo(expected);
        var next = verifier.verify(json.readTree(switched.body()).get("access_token").asText(), "FORM");
        assertThat(next.sid()).isNotEqualTo(sid);
        assertThat(snapshot(next.sid())).isEqualTo(expected);
        assertThat(switched.body() + rotated.body() + replacement.body()).doesNotContain("binding_id", "openid");
    }

    private UUID bindingId() {
        return jdbc.queryForObject("SELECT id FROM iam_external_identity WHERE account_id=? AND app_id=?",
                UUID.class, account, appId);
    }

    private UUID snapshot(UUID sid) {
        return jdbc.queryForObject("SELECT wechat_binding_id FROM iam_refresh_session WHERE session_id=?", UUID.class, sid);
    }

    @Test
    void refreshRotatesWithoutChangingPreferenceAndReplayRevokesOnlyItsSession() throws Exception {
        bound();
        var first = tenant("MEMBER", 0);
        var second = tenant("MEMBER", 1);
        var initial = json.readTree(loginMini().body());
        var at = initial.get("access_token").asText();
        var old = initial.get("refresh_token").asText();
        var sid = verifier.verify(at, "FORM").sid();
        var switched = json.readTree(switchTenant(at, second).body());
        var rotated = refreshMini(old);
        assertThat(rotated.statusCode()).as(rotated.body()).isEqualTo(200);
        assertThat(rotated.headers().firstValue("Cache-Control")).contains("no-store");
        var body = json.readTree(rotated.body());
        assertThat(body.size()).isEqualTo(8);
        var relation = current(jdbc, account, UUID.fromString(body.path("tenant_id").asText()));
        assertThat(body.path("membership_id").asText()).isEqualTo(relation.id().toString());
        assertThat(body.path("membership_version").asLong()).isEqualTo(relation.version());
        assertThat(verifier.verify(body.get("access_token").asText(), "FORM").membership()).isEqualTo(relation.id());
        assertThat(body.get("tenant_id").asText()).isEqualTo(first.toString());
        assertThat(body.get("tenant_fallback").booleanValue()).isFalse();
        assertThat(body.get("token_type").asText()).isEqualTo("Bearer");
        assertThat(body.get("expires_in").asLong()).isPositive();
        var next = body.get("refresh_token").asText();
        assertThat(next).isNotEqualTo(old);
        assertThat(verifier.verify(body.get("access_token").asText(), "FORM").sid()).isEqualTo(sid);
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", UUID.class, account)).isEqualTo(second);
        assertThat(jdbc.queryForList("SELECT token_hash FROM iam_refresh_token WHERE session_id=?", String.class, sid))
                .containsExactlyInAnyOrder(SessionDigest.hash(old), SessionDigest.hash(next));
        var replay = refreshMini(old);
        error(replay, 401, "REFRESH_REPLAY_DETECTED");
        assertThat(jdbc.queryForList("SELECT summary FROM iam_audit_log WHERE request_id=? AND action='REFRESH'", String.class,
                json.readTree(replay.body()).get("request_id").asText())).containsExactly("REFRESH_REPLAY_DETECTED");
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("REVOKED");
        error(refreshMini(next), 401, "SESSION_REVOKED");
        assertThat(refreshMini(switched.get("refresh_token").asText()).statusCode()).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE iam_account SET account_token_version=account_token_version+1 WHERE account_id=?",
            "UPDATE iam_tenant SET tenant_version=tenant_version+1 WHERE tenant_id=?",
            "UPDATE iam_account_tenant SET membership_version=membership_version+2 WHERE tenant_id=?",
            "UPDATE iam_tenant_subscription SET entitlement_version=entitlement_version+2 WHERE tenant_id=?"})
    void refreshRejectsChangedSnapshotWithoutConsumingToken(String update) throws Exception {
        bound();
        var tenant = tenant("MEMBER", 0);
        String raw = json.readTree(loginMini().body()).get("refresh_token").asText();
        jdbc.update(update, update.endsWith("account_id=?") ? account : tenant);
        error(refreshMini(raw), 401, "SESSION_REVOKED");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                WHERE r.token_hash=? AND r.consumed_at IS NULL AND s.account_token_version=1
                  AND s.tenant_version=1 AND s.membership_version=1 AND s.entitlement_version=1
                """, Integer.class, SessionDigest.hash(raw))).isOne();
    }

    @Test
    void replayWhileProductDisabledRevokesSession() throws Exception {
        bound();
        tenant("MEMBER", 0);
        var initial = json.readTree(loginMini().body());
        var sid = verifier.verify(initial.get("access_token").asText(), "FORM").sid();
        var old = initial.get("refresh_token").asText();
        var rotated = refreshMini(old);
        assertThat(rotated.statusCode()).isEqualTo(200);
        var next = json.readTree(rotated.body()).get("refresh_token").asText();
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        try {
            error(refreshMini(next), 403, "ACCESS_DENIED");
            assertThat(jdbc.queryForObject("SELECT consumed_at IS NULL FROM iam_refresh_token WHERE token_hash=?",
                    Boolean.class, SessionDigest.hash(next))).isTrue();
            var replay = refreshMini(old);
            error(replay, 401, "REFRESH_REPLAY_DETECTED");
            assertThat(jdbc.queryForList("SELECT summary FROM iam_audit_log WHERE request_id=? AND action='REFRESH'",
                    String.class, json.readTree(replay.body()).get("request_id").asText()))
                    .containsExactly("REFRESH_REPLAY_DETECTED");
            assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("REVOKED");
        } finally {
            jdbc.update("UPDATE iam_product SET status='ACTIVE' WHERE id=?", product);
        }
        error(refreshMini(next), 401, "SESSION_REVOKED");
    }

    @Test
    void refreshRejectsWrongClientOrBodyBeforeRotation() throws Exception {
        bound();
        var tenant = tenant("MEMBER", 0);
        String raw = json.readTree(loginMini().body()).get("refresh_token").asText();
        error(send("refresh", Map.of("client_id", web.getClientId(), "refresh_token", raw)), 403, "ACCESS_DENIED");
        error(send("refresh", Map.of("client_id", clientId, "refresh_token", raw, "tenant_id", tenant)), 400, "INVALID_REQUEST");
        error(refreshMini(businessSession(tenant).refreshToken().getTokenValue()), 401, "INVALID_TOKEN");
        assertThat(refreshMini(raw).statusCode()).isEqualTo(200);
    }

    private void changeAvailability(String admin, UUID subscriptionTenant, String status) throws Exception {
        boolean global = subscriptionTenant == null;
        String path = global ? "/api/admin/products/" + product
                : "/api/admin/tenants/" + subscriptionTenant + "/subscriptions/" + product;
        var body = json.createObjectNode().put("status", status);
        if (!global) {
            long version = jdbc.queryForObject("""
                    SELECT entitlement_version FROM iam_tenant_subscription WHERE tenant_id=? AND product_id=?
                    """, Long.class, subscriptionTenant, product);
            body.put("starts_at", clock.instant().minusSeconds(30).getEpochSecond()).putNull("expires_at")
                    .put("expected_version", version);
        }
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Authorization", "Bearer " + admin).header("Content-Type", "application/json")
                .method(global ? "PATCH" : "PUT", HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)))
                .build();
        var result = http.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(result.statusCode()).as(result.body()).isEqualTo(global ? 204 : 200);
    }

    @ParameterizedTest(name = "Web and mini share availability, global product change = {0}")
    @ValueSource(booleans = {true, false})
    void productAndSubscriptionChangesInvalidateBothClientsWithinScope(boolean global) throws Exception {
        String admin = independentPlatformToken();
        bound();
        var first = tenant("MEMBER", 0);
        var second = tenant("MEMBER", 1);
        var mini = json.readTree(loginMini().body());
        assertThat(mini.path("tenant_id").asText()).isEqualTo(first.toString());
        String miniAccess = mini.get("access_token").asText();
        var webTokens = businessSession(first);
        String webAccess = webTokens.accessToken().getTokenValue();
        String otherAccess = businessSession(second).accessToken().getTokenValue();
        assertThat(get("/api/iam/me", webAccess, null).statusCode()).isEqualTo(200);
        assertThat(get("/api/iam/me", miniAccess, null).statusCode()).isEqualTo(200);

        UUID subscriptionTenant = global ? null : first;
        changeAvailability(admin, subscriptionTenant, "DISABLED");
        try {
            assertThat(get("/api/iam/me", admin, null).statusCode()).isEqualTo(200);
            assertThat(get("/api/iam/me", webAccess, null).statusCode()).isEqualTo(401);
            assertThat(get("/api/iam/me", miniAccess, null).statusCode()).isEqualTo(401);
            assertThat(get("/api/iam/me", otherAccess, null).statusCode()).isEqualTo(global ? 401 : 200);
            if (global) {
                error(loginMini(), 403, "ACCESS_DENIED");
            } else {
                var fallback = loginMini();
                assertThat(fallback.statusCode()).isEqualTo(200);
                assertThat(json.readTree(fallback.body()).path("tenant_id").asText()).isEqualTo(second.toString());
                assertThat(switchTenant(otherAccess, first).statusCode()).isEqualTo(403);
            }
        } finally {
            changeAvailability(admin, subscriptionTenant, "ACTIVE");
        }

        assertThat(get("/api/iam/me", webAccess, null).statusCode()).isEqualTo(401);
        assertThat(get("/api/iam/me", miniAccess, null).statusCode()).isEqualTo(401);
        error(refreshMini(mini.get("refresh_token").asText()), 401, "SESSION_REVOKED");
        var webRefresh = token(Map.of("grant_type", "refresh_token",
                "refresh_token", webTokens.refreshToken().getTokenValue()), clientSecret);
        assertThat(webRefresh.statusCode()).isEqualTo(400);
        assertThat(webRefresh.body()).contains("invalid_grant", "SESSION_REVOKED");
        String newWebAccess = businessSession(first).accessToken().getTokenValue();
        assertThat(get("/api/iam/me", newWebAccess, null).statusCode()).isEqualTo(200);
        var login = loginMini();
        assertThat(login.statusCode()).isEqualTo(200);
        var fresh = json.readTree(login.body());
        if (global) {
            assertThat(fresh.path("tenant_id").asText()).isEqualTo(first.toString());
        } else {
            // 停订期间小程序已自动进入第二个租户，恢复后可以切回第一个租户。
            assertThat(fresh.path("tenant_id").asText()).isEqualTo(second.toString());
            assertThat(switchTenant(fresh.get("access_token").asText(), first).statusCode()).isEqualTo(200);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void firstBindPhoneExchangeAndBackgroundShareOrdinaryFetch(boolean broken, CapturedOutput logs) throws Exception {
        tenant("MEMBER", 0);
        var mapping = registrations.requireActiveProduct(clientId).mapping();
        var ticket = ticket();
        String key = WechatTokenCache.key(mapping);
        if (broken) redis.opsForValue().set(key, "damaged", Duration.ofSeconds(60));
        var upstream = new MockWechatServer();
        upstream.phone(appId, phone);
        if (broken) upstream.token(appId);
        upstream.number(appId, phone, "another-phone-code");
        when(stableTokens.fetch(eq(app), any())).thenAnswer(call ->
                upstream.tokens.fetch(call.getArgument(0), call.getArgument(1)));
        doAnswer(call -> upstream.phones.verify(call.getArgument(0), call.getArgument(1)))
                .when(phones).verify(any(), anyString());

        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var binding = executor.submit(() -> bind(ticket));
            if (broken) {
                assertThatThrownBy(() -> shared.forBackground(mapping, null))
                        .hasMessage("AUTH_STATE_UNAVAILABLE");
            } else {
                assertThat(shared.forBackground(mapping, null).accessToken()).isEqualTo("mock-token");
            }
            var result = binding.get(10, TimeUnit.SECONDS);
            assertThat(result.statusCode()).isEqualTo(200);
            assertThat(result.body()).doesNotContain("mock-token", "token_version", "openid");
        }
        var context = new PhoneContext(appId, () -> shared.forPhone(mapping));
        assertThat(upstream.phones.verify(context, "another-phone-code")).isEqualTo(phone);
        verify(stableTokens, times(broken ? 2 : 1)).fetch(eq(app), any());
        assertThat(bindings()).isOne();
        error(bind(ticket), 401, "INVALID_CREDENTIALS");
        upstream.verify();
        assertThat(logs.getAll()).doesNotContain("mock-token", "mock-secret", "another-phone-code", phone, openid);
    }

    @Test
    void rejectedPhoneTokenRecoversOnNewTicketWithoutBackgroundOrCodeReplay() throws Exception {
        tenant("MEMBER", 0);
        var upstream = new MockWechatServer();
        upstream.token(appId);
        upstream.rejectPhoneToken(42001);
        upstream.token(appId);
        upstream.number(appId, phone, "new-phone-code");
        when(stableTokens.fetch(app, Usage.PHONE)).thenAnswer(call -> upstream.tokens.fetch(app, Usage.PHONE));
        doAnswer(call -> upstream.phones.verify(call.getArgument(0), call.getArgument(1)))
                .when(phones).verify(any(), anyString());

        String original = ticket();
        error(bind(original), 503, "AUTH_STATE_UNAVAILABLE");
        error(bind(original), 401, "INVALID_CREDENTIALS");
        assertThat(bindings()).isZero();
        noSession();
        verify(stableTokens, times(1)).fetch(app, Usage.PHONE);

        var next = send("wechat/bind", Map.of("binding_ticket", ticket(), "phone_code", "new-phone-code"));
        assertThat(next.statusCode()).isEqualTo(200);
        verify(stableTokens, times(2)).fetch(app, Usage.PHONE);
        assertThat(bindings()).isOne();
        upstream.verify();
    }

    @Test
    void fullHttpFlowWithoutUnionidAndMembershipRestoration(CapturedOutput logs) throws Exception {
        var first = tenant("MEMBER", 0);
        var second = tenant("MEMBER", 1);
        var upstream = new MockWechatServer();
        upstream.login(appId, "login-code", openid);
        upstream.phone(appId, phone);
        upstream.login(appId, "another-code", openid);
        doAnswer(call -> upstream.exchange.openid(call.getArgument(0), call.getArgument(1)))
                .when(exchange).openid(any(), anyString());
        when(stableTokens.fetch(app, Usage.PHONE)).thenAnswer(call -> upstream.tokens.fetch(call.getArgument(0), Usage.PHONE));
        doAnswer(call -> upstream.phones.verify(call.getArgument(0), call.getArgument(1)))
                .when(phones).verify(any(), anyString());

        var original = json.readTree(bind(ticket()).body());
        assertThat(original.path("tenant_id").asText()).isEqualTo(first.toString());
        var current = json.readTree(refreshMini(original.get("refresh_token").asText()).body());
        var switched = json.readTree(switchTenant(current.get("access_token").asText(), second).body());
        jdbc.update("""
                UPDATE iam_account_tenant SET status='REMOVED', removed_at=now(), membership_version=membership_version+1
                WHERE tenant_id=? AND account_id=?
                """, first, account);
        jdbc.update("""
                UPDATE iam_account_tenant SET status='ACTIVE', removed_at=NULL, membership_version=membership_version+1
                WHERE tenant_id=? AND account_id=?
                """, first, account);
        assertThat(get("/api/iam/me", current.get("access_token").asText(), null).statusCode()).isEqualTo(401);
        error(refreshMini(current.get("refresh_token").asText()), 401, "SESSION_REVOKED");
        assertThat(refreshMini(switched.get("refresh_token").asText()).statusCode()).isEqualTo(200);
        var again = send("wechat/login", Map.of("client_id", clientId, "code", "another-code"));
        assertThat(again.statusCode()).as(again.body()).isEqualTo(200);
        assertThat(json.readTree(again.body()).get("tenant_id").asText()).isEqualTo(second.toString());
        assertThat(bindings()).isOne();
        upstream.verify();
        assertThat(logs.getAll()).doesNotContain("mock-token", "ignored-key", "another-code", phone, openid, "mock-secret");
    }

    @Test
    void expiredTicketAndFailedPhoneExchangeNeverPermitReplay() throws Exception {
        String expired = ticket();
        redis.expire("iam:wechat:binding:" + SessionDigest.hash(expired), java.time.Duration.ZERO);
        error(bind(expired), 401, "INVALID_CREDENTIALS");
        verifyNoInteractions(phones);
        String fresh = ticket();
        when(phones.verify(forApp(app), eq("phone-code"))).thenThrow(new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE));
        error(bind(fresh), 503, "AUTH_STATE_UNAVAILABLE");
        error(bind(fresh), 401, "INVALID_CREDENTIALS");
        verify(phones, times(1)).verify(forApp(app), eq("phone-code"));
        assertThat(bindings()).isZero();
        noSession();
    }

    @Test
    void rejectedResponseFormatOrDuplicateFieldDoesNotConsumeTicket() throws Exception {
        tenant("MEMBER", 0);
        var ticket = ticket();
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/wechat/bind"))
                .header("Content-Type", "application/json");
        var duplicate = """
                {"binding_ticket":"%s","phone_code":"ignored","phone_code":"phone-code"}
                """.formatted(ticket);
        var malformed = http.send(request.POST(HttpRequest.BodyPublishers.ofString(duplicate)).build(),
                HttpResponse.BodyHandlers.ofString());
        error(malformed, 400, "INVALID_REQUEST");
        var body = json.writeValueAsString(Map.of("binding_ticket", ticket, "phone_code", "phone-code"));
        var unsupported = http.send(request.header("Accept", "text/html")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(unsupported.statusCode()).isEqualTo(406);
        verifyNoInteractions(phones);
        assertThat(bind(ticket).statusCode()).isEqualTo(200);
    }
}
