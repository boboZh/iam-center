package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.identity.AccountPasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@ActiveProfiles("test")
@TestPropertySource(properties = "iam.sms.resend-seconds=1")
class SmsPasswordIT extends WebAuthFixture {
    private static final String SEND = "/api/auth/sms/send";
    private static final String SET = "/api/auth/password/set";
    private static final String RESET = "/api/auth/password/reset-by-sms";
    private final String replacement = AccountPasswordPolicy.PERSONAL.generate();
    @Autowired MockSmsGateway gateway;

    private String passwordlessSession() {
        jdbc.update("UPDATE iam_account SET password_hash=NULL WHERE account_id=?", account);
        return portal.create(account, 1, Instant.MAX, PortalFlowStore.Source.SMS_CODE).cookie();
    }

    private String send(String cookie, SmsPurpose purpose) throws Exception {
        var body = purpose == SmsPurpose.SET_PASSWORD ? Map.of("purpose", purpose.name())
                : Map.of("purpose", purpose.name(), "phone", "+86 " + phone);
        assertThat(post(SEND, cookie, body).statusCode()).isEqualTo(204);
        String value = gateway.take(phone, purpose);
        assertThat(value).matches("[0-9]{6}");
        return value;
    }

    private void assertChanged(HttpResponse<String> response, String action) throws Exception {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(204);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().firstValue("Set-Cookie")).contains(PortalSession.CLEAR);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action=? AND result='SUCCESS'",
                Integer.class, account, action)).isOne();
        assertThat(login("business", phone, password).statusCode()).isEqualTo(401);
        assertThat(login("business", phone, replacement).statusCode()).isEqualTo(200);
    }

    @Test
    void firstPasswordRequiresOwnPhoneAndAnAuthenticatedSessionWithoutPassword() throws Exception {
        tenant("MEMBER", 0);
        String cookie = passwordlessSession();
        assertThat(post(SEND, cookie, Map.of("purpose", "SET_PASSWORD", "phone", phone)).statusCode()).isEqualTo(400);
        assertThat(post(SEND, flows.start(parameters("business")).cookie(), Map.of("purpose", "SET_PASSWORD"))
                .statusCode()).isEqualTo(401);
        String code = send(cookie, SmsPurpose.SET_PASSWORD);
        var body = Map.of("new_password", replacement, "code", code);
        assertThat(post(SET, cookie, Map.of("new_password", replacement, "code", code, "phone", phone))
                .statusCode()).isEqualTo(400);
        assertThat(post(SET, passwordlessSession(), body).statusCode()).isEqualTo(401);
        assertChanged(post(SET, cookie, body), "SET_PASSWORD");
        assertThat(post(SET, cookie, body).statusCode()).isEqualTo(401);
        String current = cookie(login("business", phone, replacement));
        assertThat(post(SET, current, body).statusCode()).isEqualTo(409);
        assertThat(post(SEND, current, Map.of("purpose", "SET_PASSWORD")).statusCode()).isEqualTo(403);

        // 测试环境缩短发送间隔。设密后从新的业务授权请求再用短信登录。
        var start = flows.start(parameters("business")).cookie();
        org.awaitility.Awaitility.await().atMost(5, TimeUnit.SECONDS).untilAsserted(() ->
                assertThat(post(SEND, start, Map.of("purpose", "LOGIN", "phone", phone)).statusCode()).isEqualTo(204));
        assertThat(post("/api/auth/login/sms", start, Map.of("phone", phone, "code", gateway.take(phone, SmsPurpose.LOGIN)))
                .statusCode()).isEqualTo(200);
    }

    @Test
    void recoveryRequiresBusinessFlowAndCorrectPurposeAndIsOneTime() throws Exception {
        tenant("MEMBER", 0);
        var start = flows.start(parameters("business")).cookie();
        String code = send(start, SmsPurpose.RESET_PASSWORD);
        var body = Map.of("new_password", replacement, "phone", phone, "code", code);
        assertThat(post(RESET, flows.start(parameters("business")).cookie(), body).statusCode()).isEqualTo(401);
        assertThat(post("/api/auth/login/sms", start, Map.of("phone", phone, "code", code)).statusCode()).isEqualTo(401);
        assertChanged(post(RESET, start, body), "RESET_PASSWORD");
        assertThat(post(RESET, start, body).statusCode()).isEqualTo(401);
    }

    @Test
    void recoveryRejectsCurrentPasswordWithoutRevokingSessions() throws Exception {
        var issued = businessSession(tenant("MEMBER", 0));
        var session = portal.create(account, 1);
        var start = flows.start(parameters("business")).cookie();
        var body = Map.of("phone", phone, "code", send(start, SmsPurpose.RESET_PASSWORD), "new_password", password);

        var rejected = post(RESET, start, body);
        assertThat(rejected.statusCode()).isEqualTo(400);
        assertThat(json.readTree(rejected.body()).path("code").asText()).isEqualTo("INVALID_REQUEST");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account)).isEqualTo(1L);
        assertThat(portal.readIdentity(session.cookie())).isEqualTo(session.identity());
        assertThat(get("/api/iam/me", issued.accessToken().getTokenValue(), null).statusCode()).isEqualTo(200);
        assertThat(post(RESET, start, body).statusCode()).isEqualTo(401);
    }

    @Test
    void recoveryNeverSetsFirstPassword() throws Exception {
        passwordlessSession();
        var start = flows.start(parameters("business")).cookie();
        var body = Map.of("new_password", replacement, "phone", phone, "code", send(start, SmsPurpose.RESET_PASSWORD));
        assertThat(post(RESET, start, body).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT password_hash IS NULL AND account_token_version=1 FROM iam_account WHERE account_id=?",
                Boolean.class, account)).isTrue();
    }

    @Test
    void disabledAfterSendingCannotRecover() throws Exception {
        var start = flows.start(parameters("business")).cookie();
        String code = send(start, SmsPurpose.RESET_PASSWORD);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
        assertThat(post(RESET, start, Map.of("new_password", replacement, "phone", phone, "code", code)).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT status FROM iam_account WHERE account_id=?", String.class, account)).isEqualTo("DISABLED");
    }

    @Test
    void administratorsCannotUsePersonalPasswordEndpoints() throws Exception {
        tenantAdmin();
        String admin = portal.create(account, 1).cookie();
        assertThat(post(SEND, admin, Map.of("purpose", "SET_PASSWORD")).statusCode()).isEqualTo(403);
        assertThat(post(SET, admin, Map.of("new_password", replacement, "code", "123456")).statusCode()).isEqualTo(403);
        for (String entry : java.util.List.of("platform", "tenant")) {
            var start = flows.start(parameters(entry)).cookie();
            assertThat(post(SEND, start, Map.of("purpose", "RESET_PASSWORD", "phone", phone)).statusCode()).isEqualTo(403);
            assertThat(post(RESET, start, Map.of("new_password", replacement, "phone", phone, "code", "123456"))
                    .statusCode()).isEqualTo(403);
        }
        var start = flows.start(parameters("business")).cookie();
        var body = Map.of("new_password", replacement, "phone", phone, "code", send(start, SmsPurpose.RESET_PASSWORD));
        assertThat(post(RESET, start, body).statusCode()).isEqualTo(401);
        assertThat(login("tenant", username, password).statusCode()).isEqualTo(200);
    }

    @Test
    void weakPasswordAndMissingCsrfNeverChangeCredentials() throws Exception {
        String cookie = passwordlessSession();
        String code = send(cookie, SmsPurpose.SET_PASSWORD);
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + SET))
                .header("Cookie", "__Host-iam=" + cookie).header("Origin", "https://iam.test")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(Map.of("code", code, "new_password", replacement))));
        assertThat(http.send(request.build(), HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(403);
        assertThat(post(SET, cookie, Map.of("code", code, "new_password", "weak")).statusCode()).isEqualTo(400);
        assertThat(jdbc.queryForObject("SELECT password_hash IS NULL AND account_token_version=1 FROM iam_account WHERE account_id=?",
                Boolean.class, account)).isTrue();
        assertThat(portal.readIdentity(cookie).account()).isEqualTo(account);
    }

    @ParameterizedTest
    @ValueSource(strings = {SET, "/api/auth/change-password", RESET})
    void passwordWriteRevokesAllSessionsWithoutChangingMembershipOrWechat(String path) throws Exception {
        UUID first = tenant("MEMBER", 0);
        UUID second = tenant("MEMBER", 1);
        String cookie = SET.equals(path) ? passwordlessSession() : portal.create(account, 1).cookie();
        var other = portal.create(account, 1, Instant.MAX, PortalFlowStore.Source.SMS_CODE);
        var issued = List.of(businessSession(first), businessSession(second));
        jdbc.update("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI','app',?)
                """, account, "open_" + account);
        var response = switch (path) {
            case SET -> post(SET, cookie, Map.of("new_password", replacement, "code", send(cookie, SmsPurpose.SET_PASSWORD)));
            case RESET -> {
                var start = flows.start(parameters("business")).cookie();
                yield post(RESET, start, Map.of("new_password", replacement, "phone", phone,
                        "code", send(start, SmsPurpose.RESET_PASSWORD)));
            }
            default -> post(path, cookie, Map.of("old_password", password, "new_password", replacement));
        };
        assertThat(response.statusCode()).as(response.body()).isEqualTo(204);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account))
                .isEqualTo(2L);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session s JOIN iam_refresh_token r USING(session_id)
                WHERE s.account_id=? AND s.status='REVOKED' AND s.revoked_at IS NOT NULL AND r.revoked_at IS NOT NULL
                  AND s.revoke_reason=?
                """, Integer.class, account, RESET.equals(path) ? "PASSWORD_RESET" : "PASSWORD_CHANGED")).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NOT NULL",
                Integer.class, account)).isEqualTo(2);
        assertThat(jdbc.queryForList("""
                SELECT tenant_id FROM iam_account_tenant WHERE account_id=? AND status='ACTIVE' AND iam_role='MEMBER'
                    AND membership_version=1 AND removed_at IS NULL
                """, UUID.class, account)).containsExactlyInAnyOrder(first, second);
        assertThat(jdbc.queryForList("SELECT openid FROM iam_external_identity WHERE account_id=?", String.class, account))
                .containsExactly("open_" + account);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?", Integer.class,
                "iam:account:ver:" + account)).isZero();
        for (String old : List.of(cookie, other.cookie())) {
            assertThat(post("/api/auth/logout-all", old, Map.of()).statusCode()).isEqualTo(401);
        }
        for (var session : issued) {
            assertThat(get("/api/iam/me", session.accessToken().getTokenValue(), null).statusCode()).isEqualTo(401);
            var refresh = token(Map.of("grant_type", "refresh_token", "refresh_token",
                    session.refreshToken().getTokenValue()), clientSecret);
            assertThat(refresh.statusCode()).isEqualTo(400);
            assertThat(refresh.body()).contains("invalid_grant");
        }
        assertThat(login("business", phone, password).statusCode()).isEqualTo(401);
        assertThat(login("business", phone, replacement).statusCode()).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {SET, RESET})
    void concurrentSubmissionsConsumeOneCodeAndIncrementVersionOnce(String path) throws Exception {
        String cookie = SET.equals(path) ? passwordlessSession() : flows.start(parameters("business")).cookie();
        var body = SET.equals(path)
                ? Map.of("new_password", replacement, "code", send(cookie, SmsPurpose.SET_PASSWORD))
                : Map.of("new_password", replacement, "phone", phone, "code", send(cookie, SmsPurpose.RESET_PASSWORD));
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = workers.submit(() -> post(path, cookie, body).statusCode());
            var second = workers.submit(() -> post(path, cookie, body).statusCode());
            assertThat(List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(204, 401);
        }
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account))
                .isEqualTo(2L);
    }
}
