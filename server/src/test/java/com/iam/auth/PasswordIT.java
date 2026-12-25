package com.iam.auth;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import com.iam.common.SessionDigest;
import com.iam.identity.AccountPasswordPolicy;
import com.iam.infrastructure.AuthStateCache;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;

class PasswordIT extends WebAuthFixture {
    @MockitoSpyBean AuthStateCache cache;
    final String replacement = AccountPasswordPolicy.PLATFORM.generate();

    private Map<String, String> body(String oldPassword, String newPassword) {
        return Map.of("old_password", oldPassword, "new_password", newPassword);
    }

    private String forced() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        var response = login("platform", username, password);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("CHANGE_PASSWORD");
        return cookie(response);
    }

    private void assertUncounted(HttpResponse<String> response, int status, String code) throws Exception {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(json.readTree(response.body()).path("code").asText()).isEqualTo(code);
        assertThat(redis.hasKey("iam:limit:change-password:" + account)).isFalse();
    }

    @Test
    void revokedBearerIsRejectedBeforePasswordVerificationAndQuota() throws Exception {
        var issued = businessSession(tenant("MEMBER", 0));
        jdbc.update("UPDATE iam_refresh_session SET status='REVOKED',revoked_at=now() WHERE account_id=?", account);
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/change-password"))
                .header("Authorization", "Bearer " + issued.accessToken().getTokenValue())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body("wrong", replacement)))).build();
        assertUncounted(http.send(request, HttpResponse.BodyHandlers.ofString()), 401, "SESSION_REVOKED");
    }

    @Test
    void outdatedPasswordPreSessionCannotCheckPasswordsOrUseQuota() throws Exception {
        String pending = forced();
        jdbc.update("UPDATE iam_account SET account_token_version=account_token_version+1 WHERE account_id=?", account);
        assertUncounted(post("/api/auth/change-password", pending, body("wrong", replacement)), 401, "SESSION_REVOKED");
        assertUncounted(post("/api/auth/change-password", pending, body(password, "bad 密码")), 401, "SESSION_REVOKED");

        String fresh = forced();
        var rejected = post("/api/auth/change-password", fresh, body("wrong", replacement));
        assertThat(rejected.statusCode()).isEqualTo(401);
        assertThat(json.readTree(rejected.body()).path("code").asText()).isEqualTo("INVALID_CREDENTIALS");
        assertThat(redis.opsForValue().get("iam:limit:change-password:" + account)).isEqualTo("1");
    }

    @Test
    void legacyPersonalAdminPreSessionCannotChangePassword() throws Exception {
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN',must_change_password=true WHERE account_id=?", account);
        String pending = flows.start(parameters("platform")).cookie();
        flows.attach(pending, new PortalFlowStore.Pending(parameters("platform"), account, 1L, "CHANGE_PASSWORD",
                null, false, clock.instant().plusSeconds(300), PortalFlowStore.Source.PASSWORD));
        assertUncounted(post("/api/auth/change-password", pending, body(password, replacement)), 403, "FORBIDDEN_ADMIN_SCOPE");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isOne();
    }

    @Test
    void guardedPasswordPreSessionDoesNotUseQuota() throws Exception {
        String pending = forced();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                "iam:account:ver:" + account, UUID.randomUUID());
        assertUncounted(post("/api/auth/change-password", pending, body("wrong", replacement)), 503, "AUTH_STATE_UNAVAILABLE");
    }

    private PortalSession.Created forcedFromSso() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        var session = portal.create(account, 1);
        String query = parameters("platform").entrySet().stream()
                .map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/authorize?" + query))
                .header("Cookie", "__Host-iam=" + session.cookie()).GET().build();
        var response = http.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location")).contains("https://iam.test/change-password");
        return session;
    }

    @Test
    void forcedStepAttachedToRevokedSsoDoesNotAuthenticateOrUseQuota() throws Exception {
        var session = forcedFromSso();
        portal.logout(session.identity());
        assertUncounted(post("/api/auth/change-password", session.cookie(), body(password, replacement)), 401, "SESSION_REVOKED");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(1);
    }

    @Test
    void forcedStepRechecksSsoAfterPreparingProtection() throws Exception {
        var session = forcedFromSso();
        doAnswer(invocation -> {
            portal.logout(session.identity());
            return invocation.callRealMethod();
        }).when(cache).prepareBlock(any());
        var response = post("/api/auth/change-password", session.cookie(), body(password, replacement));
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(json.readTree(response.body()).path("code").asText()).isEqualTo("SESSION_REVOKED");
        assertThat(redis.opsForValue().get("iam:limit:change-password:" + account)).isEqualTo("1");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(1);
    }

    @Test
    void forcedChangeRejectsCurrentPasswordUntilCredentialsActuallyChange() throws Exception {
        var issued = businessSession(tenant("MEMBER", 0));
        portal.create(account, 1);
        String pending = forced();
        String credentialQuery = """
                SELECT password_hash, must_change_password, account_token_version FROM iam_account WHERE account_id=?
                """;
        var original = jdbc.queryForMap(credentialQuery, account);
        String refreshQuery = """
                SELECT s.status, r.revoked_at IS NOT NULL AS token_revoked
                FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                WHERE s.account_id=? AND r.token_hash=?
                """;
        String tokenHash = SessionDigest.hash(issued.refreshToken().getTokenValue());
        String liveSso = "SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL";

        var wrongOld = post("/api/auth/change-password", pending, body(replacement, password));
        assertThat(wrongOld.statusCode()).isEqualTo(401);
        assertThat(json.readTree(wrongOld.body()).path("code").asText()).isEqualTo("INVALID_CREDENTIALS");
        var reused = post("/api/auth/change-password", pending, body(password, password));
        assertThat(reused.statusCode()).isEqualTo(400);
        assertThat(json.readTree(reused.body()).path("code").asText()).isEqualTo("INVALID_REQUEST");
        assertThat(jdbc.queryForMap(credentialQuery, account)).isEqualTo(original);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                Integer.class, "iam:account:ver:" + account)).isZero();
        assertThat(jdbc.queryForMap(refreshQuery, account, tokenHash))
                .containsEntry("status", "ACTIVE").containsEntry("token_revoked", false);
        assertThat(jdbc.queryForObject(liveSso, Integer.class, account)).isEqualTo(1);
        assertThat(login("platform", username, password).body()).contains("CHANGE_PASSWORD");

        assertThat(post("/api/auth/change-password", pending, body(password, replacement)).statusCode()).isEqualTo(204);
        assertThat(jdbc.queryForMap(credentialQuery, account))
                .containsEntry("must_change_password", false).containsEntry("account_token_version", 2L);
        assertThat(jdbc.queryForMap(refreshQuery, account, tokenHash))
                .containsEntry("status", "REVOKED").containsEntry("token_revoked", true);
        assertThat(jdbc.queryForObject(liveSso, Integer.class, account)).isZero();
        assertThat(login("platform", username, password).statusCode()).isEqualTo(401);
        assertThat(login("platform", username, replacement).body()).contains("CONTINUE");
    }

    @Test
    void ordinarySelfChangeKeepsExistingPasswordPolicy() throws Exception {
        var session = portal.create(account, 1);
        var response = post("/api/auth/change-password", session.cookie(), body(password, password));
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account)).isEqualTo(2);
    }

    @Test
    void forcedPasswordChangeClearsFlagAndRequiresFreshLogin() throws Exception {
        String cookie = forced();
        var response = post("/api/auth/change-password", cookie, body(password, replacement));
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.headers().firstValue("Set-Cookie").orElseThrow()).contains("Max-Age=0");
        assertThat(jdbc.queryForObject("SELECT must_change_password FROM iam_account WHERE account_id=?", Boolean.class, account)).isFalse();
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(2);
        assertThat(login("platform", username, password).statusCode()).isEqualTo(401);
        assertThat(login("platform", username, replacement).body()).contains("CONTINUE");
        assertThat(post("/api/auth/change-password", cookie, body(replacement, password)).statusCode()).isEqualTo(401);
    }

    @Test
    void selfChangeRevokesAllTenantSessionsTokensAndSsoAndPreservesWechat() throws Exception {
        UUID first = tenant("MEMBER", 0);
        UUID second = tenant("MEMBER", 1);
        businessSession(first);
        businessSession(second);
        var firstSso = portal.create(account, 1);
        portal.create(account, 1);
        jdbc.update("INSERT INTO iam_external_identity(account_id,provider,app_id,openid) VALUES (?,'WECHAT_MINI','app',?)", account, "open_" + account);
        assertThat(post("/api/auth/change-password", firstSso.cookie(), body(password, replacement)).statusCode()).isEqualTo(204);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND status='ACTIVE'", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id) WHERE s.account_id=? AND r.revoked_at IS NULL", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_external_identity WHERE account_id=?", Integer.class, account)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?", Integer.class, "iam:account:ver:" + account)).isZero();
    }

    @Test
    void wrongOldPasswordAndInvalidNewPasswordNeverWriteGuardOrChangeCredentials() throws Exception {
        var session = portal.create(account, 1);
        assertThat(post("/api/auth/change-password", session.cookie(), body("wrong", replacement)).statusCode()).isEqualTo(401);
        assertThat(post("/api/auth/change-password", session.cookie(), body(password, "bad 密码")).statusCode()).isEqualTo(400);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?", Integer.class, "iam:account:ver:" + account)).isZero();
        assertThat(passwords.matches(password, jdbc.queryForObject("SELECT password_hash FROM iam_account WHERE account_id=?", String.class, account))).isTrue();
    }

    @Test
    void validatesOldPasswordUsingLegacyRulesWithoutTrimming() throws Exception {
        String legacy = " old ";
        jdbc.update("UPDATE iam_account SET password_hash=? WHERE account_id=?", "{bcrypt}" + new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder().encode(legacy), account);
        var session = portal.create(account, 1);
        assertThat(post("/api/auth/change-password", session.cookie(), body(legacy.trim(), replacement)).statusCode()).isEqualTo(401);
        assertThat(post("/api/auth/change-password", session.cookie(), body(legacy, replacement)).statusCode()).isEqualTo(204);
    }

    @Test
    void expiredPreSessionCannotChangePasswordEvenWhenRedisHasNotExpired() throws Exception {
        String pending = forced();
        clock.advance(Duration.ofMinutes(5));
        assertThat(post("/api/auth/change-password", pending, body(password, replacement)).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(1);
    }

    @Test
    void currentSuperAdminRoleAlwaysRejectsApplicationPasswordChange() throws Exception {
        var session = portal.create(account, 1);
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_SUPER_ADMIN' WHERE account_id=?", account);
        var response = post("/api/auth/change-password", session.cookie(), body(password, replacement));
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("FORBIDDEN_ADMIN_SCOPE");
    }

    @Test
    void bearerSelfChangeValidatesSessionAndRevokesItsRefreshToken() throws Exception {
        var issued = businessSession(tenant("MEMBER", 0));
        var request = java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://localhost:" + port + "/api/auth/change-password"))
                .header("Authorization", "bearer " + issued.accessToken().getTokenValue()).header("Content-Type", "application/json")
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body(password, replacement)))).build();
        assertThat(http.send(request, java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(204);
        assertThat(jdbc.queryForObject("SELECT revoked_at IS NOT NULL FROM iam_refresh_token WHERE token_hash=?", Boolean.class,
                SessionDigest.hash(issued.refreshToken().getTokenValue()))).isTrue();
        assertThat(http.send(request, java.net.http.HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
    }

    @Test
    void protectionFailureKeepsPasswordUnchangedAndGuardForRecovery() throws Exception {
        var session = portal.create(account, 1);
        doThrow(new RedisConnectionFailureException("test")).when(cache).prepareBlock(any());
        var response = post("/api/auth/change-password", session.cookie(), body(password, replacement));
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?", Integer.class, "iam:account:ver:" + account)).isEqualTo(1);
    }

    @Test
    void concurrentChangesCommitOnlyOnce() throws Exception {
        var session = portal.create(account, 1);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = workers.submit(() -> post("/api/auth/change-password", session.cookie(), body(password, replacement)).statusCode());
            var second = workers.submit(() -> post("/api/auth/change-password", session.cookie(), body(password, replacement)).statusCode());
            var codes = java.util.List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
            assertThat(codes.stream().filter(code -> code == 204).count()).isEqualTo(1);
            assertThat(codes).allMatch(code -> code == 204 || code == 401 || code == 503);
        }
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(2);
    }
}
