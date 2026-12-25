package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.common.BusinessException;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountPasswordPolicy;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import jakarta.servlet.http.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

class WebLoginIT extends WebAuthFixture {
    @Autowired PlatformTransactionManager manager;
    @Autowired TenantAuthorizationFlow authorization;

    @Test
    void databaseProvisionedOperatorsShareRoleButKeepSeparateIdentities() throws Exception {
        for (String username : new String[]{"ops_first", "ops_second"}) {
            String secret = AccountPasswordPolicy.PLATFORM.generate();
            UUID id = jdbc.queryForObject("""
                    INSERT INTO iam_account(username,display_name,password_hash,account_type,platform_role)
                    VALUES (?,?,?,'PLATFORM','PLATFORM_SUPER_ADMIN') RETURNING account_id
                    """, UUID.class, username, username, passwords.encode(AccountPasswordPolicy.PLATFORM, secret));
            var response = login("platform", username, secret);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(json.readTree(response.body()).path("next").asText()).isEqualTo("CONTINUE");
            assertThat(portal.readIdentity(cookie(response)).account()).isEqualTo(id);
        }
    }

    @Test
    void malformedLoginAndPasswordBodiesAreAuditedBeforeControllerInvocation() throws Exception {
        for (var route : Map.of(
                "/api/auth/login", "LOGIN", "/api/auth/%6cogin", "LOGIN",
                "/api/auth/confirm-tenant", "CONFIRM_TENANT", "/api/auth/%63onfirm-tenant", "CONFIRM_TENANT",
                "/api/auth/change-password", "CHANGE_PASSWORD", "/api/auth/%63hange-password", "CHANGE_PASSWORD").entrySet()) {
            String path = route.getKey();
            String action = route.getValue();
            for (String body : new String[]{"", "{"}) {
                int before = jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE action=?", Integer.class, action);
                var response = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                        .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                        HttpResponse.BodyHandlers.ofString());
                assertThat(response.statusCode()).isEqualTo(400);
                assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE action=?", Integer.class, action))
                        .isEqualTo(before + 1);
            }
        }
    }

    @Test
    void loginRejectsAmbiguousJsonBeforeCreatingSso() throws Exception {
        tenant("MEMBER", 0);
        String pending = flows.start(parameters("business")).cookie();
        var body = Map.of("identifier", phone, "password", password);
        assertStrictJson("/api/auth/login", pending, body, "identifier");
        assertThat(ssoCount()).isZero();
        assertThat(post("/api/auth/login", pending, body).statusCode()).isEqualTo(200);
    }

    @Test
    void confirmationRejectsAmbiguousJsonBeforeCreatingSso() throws Exception {
        UUID selected = tenantAdmin();
        String pending = legacyConfirmation();
        var body = Map.of("tenant_id", selected);
        assertStrictJson("/api/auth/confirm-tenant", pending, body, "tenant_id");
        assertThat(ssoCount()).isZero();
        assertThat(post("/api/auth/confirm-tenant", pending, body).statusCode()).isEqualTo(204);
    }

    @Test
    void passwordChangeRejectsAmbiguousJsonBeforeWriting() throws Exception {
        String cookie = portal.create(account, 1).cookie();
        var body = Map.of("old_password", password, "new_password", AccountPasswordPolicy.PERSONAL.generate());
        assertStrictJson("/api/auth/change-password", cookie, body, "old_password");
        assertThat(redis.hasKey("iam:limit:change-password:" + account)).isFalse();
        assertThat(post("/api/auth/change-password", cookie, body).statusCode()).isEqualTo(204);
    }

    private void assertStrictJson(String path, String cookie, Map<String, ?> body, String field) throws Exception {
        String valid = json.writeValueAsString(body);
        String duplicate = "{\"" + field + "\":\"discarded\"," + valid.substring(1);
        for (byte[] bytes : new byte[][]{duplicate.getBytes(StandardCharsets.UTF_8),
                (valid + "{}").getBytes(StandardCharsets.UTF_8), valid.getBytes(StandardCharsets.UTF_16)}) {
            assertInvalidJson(rawPost(path, cookie, bytes, "application/json", "application/json"), 400);
        }
        assertInvalidJson(rawPost(path, cookie, valid.getBytes(StandardCharsets.UTF_8),
                "application/json;charset=ISO-8859-1", "application/json"), 400);
    }

    private HttpResponse<String> rawPost(String path, String cookie, byte[] bytes, String type, String accept) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Cookie", PortalSession.COOKIE + "=" + cookie).header("Origin", "https://iam.test")
                .header("X-CSRF-Token", PortalSession.csrf(cookie)).header("Content-Type", type).header("Accept", accept)
                .POST(HttpRequest.BodyPublishers.ofByteArray(bytes)).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private void assertInvalidJson(HttpResponse<String> response, int status) throws Exception {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(response.headers().firstValue("X-CSRF-Token")).isEmpty();
        assertThat(json.readTree(response.body()).path("code").asText()).isEqualTo("INVALID_REQUEST");
        assertRejectedActor(response, null);
    }

    @Test
    void loginNegotiatesJsonBeforeCreatingSso() throws Exception {
        tenant("MEMBER", 0);
        String pending = flows.start(parameters("business")).cookie();
        byte[] body = json.writeValueAsBytes(Map.of("identifier", phone, "password", password));
        for (String accept : new String[]{"text/plain", "application/json;q=0", "application/json;charset=UTF-16LE"}) {
            var rejected = rawPost("/api/auth/login", pending, body, "application/json", accept);
            assertThat(ssoCount()).as(accept).isZero();
            assertInvalidJson(rejected, 406);
        }
        var accepted = rawPost("/api/auth/login", pending, body, "application/json",
                "application/json;charset=UTF-16LE, application/json;q=0.9");
        assertThat(accepted.statusCode()).isEqualTo(200);
        assertThat(json.readTree(accepted.body()).path("next").asText()).isEqualTo("CONTINUE");
        assertThat(ssoCount()).isOne();
    }

    @Test
    void invalidAdminUsernameCountsTowardsLoginLimits() throws Exception {
        String invalid = "admin\0" + phone;
        for (int attempt = 0; attempt < 5; attempt++) {
            var denied = login("platform", invalid, "wrong");
            assertThat(denied.statusCode()).isEqualTo(401);
            assertThat(json.readTree(denied.body()).path("code").asText()).isEqualTo("INVALID_CREDENTIALS");
            assertRejectedActor(denied, null);
        }
        var limited = login("platform", invalid, "wrong");
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).isPresent();
        assertThat(login("tenant", "other\0" + phone, "wrong").statusCode()).isEqualTo(401);
        assertThat(login("business", phone, password).statusCode()).isEqualTo(429);
        assertThat(ssoCount()).isZero();
    }

    @Test
    void successfulAndRejectedLoginEachHaveExactlyOneAudit() throws Exception {
        tenant("MEMBER", 0);
        int before = jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE action='LOGIN'", Integer.class);
        assertThat(login("business", phone, "wrong").statusCode()).isEqualTo(401);
        assertThat(login("business", phone, password).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE action='LOGIN'", Integer.class))
                .isEqualTo(before + 2);
    }

    @Test
    void businessLoginRotatesCookieAndDoesNotWritePreferenceBeforeExchange() throws Exception {
        tenant("MEMBER", 0);
        var started = flows.start(parameters("business"));
        var response = post("/api/auth/login", started.cookie(), Map.of("identifier", "+86 " + phone, "password", password));
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(json.readTree(response.body()).path("next").asText()).isEqualTo("CONTINUE");
        assertThat(cookie(response)).isNotEqualTo(started.cookie());
        assertThat(response.headers().firstValue("X-CSRF-Token")).contains(PortalSession.csrf(cookie(response)));
        assertThat(post("/api/auth/login", started.cookie(), Map.of("identifier", phone, "password", password)).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
        var request = new MockHttpServletRequest();
        request.setCookies(new Cookie(PortalSession.COOKIE, cookie(response)));
        assertThat(portal.reuse(request, TenantAuthorizationFlow.Entry.BUSINESS).account()).isEqualTo(account);
    }

    @Test
    void passwordlessCreationNeverAuthenticatesOrCreatesSso(
            @Autowired com.iam.identity.AccountService accounts) throws Exception {
        String number = Long.toString(PHONES.incrementAndGet());
        UUID tenant = subscribedTenant();
        UUID id = new TransactionTemplate(manager).execute(tx -> {
            var person = accounts.personalForMembership(number);
            jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", person.accountId(), tenant);
            return person.accountId();
        });
        for (int attempt = 0; attempt < 5; attempt++) {
            var denied = login("business", number, password);
            assertThat(denied.statusCode()).isEqualTo(401);
            assertThat(denied.body()).contains("INVALID_CREDENTIALS").doesNotContain("password_set", number);
            assertRejectedActor(denied, null);
        }
        assertThat(login("business", number, password).statusCode()).isEqualTo(429);
        assertThat(jdbc.queryForObject("""
                SELECT password_hash IS NULL AND NOT must_change_password AND account_token_version=1
                    AND NOT EXISTS (SELECT FROM iam_sso_session WHERE account_id=?)
                    AND NOT EXISTS (SELECT FROM iam_refresh_session WHERE account_id=?)
                FROM iam_account WHERE account_id=?
                """, Boolean.class, id, id, id)).isTrue();
    }

    @Test
    void existingPasswordOutsideNewPolicyStillLogsInWithoutRewritingHash() throws Exception {
        tenant("MEMBER", 0);
        String old = " 旧密码 ";
        String hash = org.springframework.security.crypto.factory.PasswordEncoderFactories
                .createDelegatingPasswordEncoder().encode(old);
        jdbc.update("UPDATE iam_account SET password_hash=? WHERE account_id=?", hash, account);
        assertThat(login("business", phone, old.strip()).statusCode()).isEqualTo(401);
        assertThat(login("business", phone, old).body()).contains("CONTINUE");
        assertThat(jdbc.queryForObject("SELECT password_hash FROM iam_account WHERE account_id=?", String.class, account))
                .isEqualTo(hash);
    }

    @Test
    void noTenantDeniesAndDedicatedAccountCannotEnterBusiness() throws Exception {
        assertThat(login("business", phone, password).body()).contains("NO_AVAILABLE_TENANT");
        jdbc.update("UPDATE iam_account SET account_type='TENANT_ADMIN',phone=NULL,username=? WHERE account_id=?", "dedicated_" + phone, account);
        assertThat(login("business", "dedicated_" + phone, password).statusCode()).isEqualTo(401);
    }

    @Test
    void rejectedLoginAndConfirmationOnlyAuditAnAuthenticatedActor() throws Exception {
        var wrong = login("platform", phone, "wrong-password");
        assertThat(wrong.statusCode()).isEqualTo(401);
        assertRejectedActor(wrong, null);
        tenantAdmin();
        var denied = login("platform", username, password);
        assertThat(denied.statusCode()).isEqualTo(403);
        assertRejectedActor(denied, account);
        var confirmation = legacyConfirmation();
        var invalidChoice = post("/api/auth/confirm-tenant", confirmation, Map.of("tenant_id", UUID.randomUUID()));
        assertThat(invalidChoice.statusCode()).isEqualTo(403);
        assertRejectedActor(invalidChoice, account);
    }

    private void assertRejectedActor(HttpResponse<String> response, UUID expected) throws Exception {
        var error = json.readTree(response.body());
        assertThat(jdbc.queryForMap("""
                SELECT actor_id,tenant_id,summary FROM iam_audit_log WHERE request_id=? AND result='FAILURE'
                """, error.get("request_id").asText()))
                .containsEntry("actor_id", expected).containsEntry("tenant_id", null)
                .containsEntry("summary", error.get("code").asText());
    }

    @Test
    void platformNeedsDedicatedUsernameAndRoleButNoTenantOrSubscription() throws Exception {
        platformAccount(null);
        assertThat(login("platform", username, password).body()).contains("FORBIDDEN_ADMIN_SCOPE");
        platformAccount("PLATFORM_AUDITOR");
        assertThat(login("platform", " " + username.toUpperCase() + " ", password).body()).contains("CONTINUE");
        assertThat(login("tenant", username, password).body()).contains("FORBIDDEN_ADMIN_SCOPE");
    }

    @Test
    void legacyRolesDoNotAuthorizePersonalByUsernameOrPhone() throws Exception {
        tenant("TENANT_ADMIN", 0);
        jdbc.update("UPDATE iam_account SET username=?,platform_role='PLATFORM_ADMIN' WHERE account_id=?", username, account);
        for (String entry : java.util.List.of("platform", "tenant")) {
            assertThat(login(entry, phone, password).statusCode()).isEqualTo(401);
            assertThat(login(entry, username, password).body()).contains("FORBIDDEN_ADMIN_SCOPE");
        }
        assertThat(ssoCount()).isZero();
        assertThat(login("business", phone, password).body()).contains("CONTINUE");
    }

    @Test
    void multipleAdminTenantsRejectLoginAndLegacyConfirmation() throws Exception {
        UUID selected = tenantAdmin();
        String pending = legacyConfirmation();
        tenant("TENANT_ADMIN", 1);
        assertThat(login("tenant", username, password).statusCode()).isEqualTo(403);
        assertThat(post("/api/auth/confirm-tenant", pending, Map.of("tenant_id", selected)).statusCode()).isEqualTo(403);
        assertThat(ssoCount()).isZero();
    }

    // 仅模拟升级前已存在的确认步骤。新登录不再生成多租户管理候选。
    private String legacyConfirmation() {
        String cookie = flows.start(parameters("tenant")).cookie();
        flows.attach(cookie, new PortalFlowStore.Pending(parameters("tenant"), account, 1L,
                "CONFIRM_TENANT", null, false, clock.instant().plusSeconds(300), PortalFlowStore.Source.PASSWORD));
        return cookie;
    }

    @Test
    void legacyConfirmationRechecksRoleAtSubmission() throws Exception {
        UUID selected = tenantAdmin();
        String pending = legacyConfirmation();
        jdbc.update("UPDATE iam_account_tenant SET iam_role='MEMBER',membership_version=2 WHERE account_id=?", account);
        assertThat(post("/api/auth/confirm-tenant", pending, Map.of("tenant_id", selected)).statusCode()).isEqualTo(403);
    }

    @Test
    void passwordConfirmationCreatesSsoAndRotatesThePendingCookie() throws Exception {
        UUID selected = tenantAdmin();
        String pending = legacyConfirmation();
        assertThat(ssoCount()).isZero();

        var response = post("/api/auth/confirm-tenant", pending, Map.of("tenant_id", selected));
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(SessionDigest.hash(cookie(response))).isNotEqualTo(SessionDigest.hash(pending));
        assertThat(ssoCount()).isOne();
        assertThat(jdbc.queryForObject("SELECT session_hash FROM iam_sso_session WHERE account_id=?", String.class, account))
                .isEqualTo(SessionDigest.hash(cookie(response)));
    }

    @Test
    void ssoConfirmationPreservesTheOriginalCookieAndAbsoluteExpiry() throws Exception {
        var confirmation = beginSsoConfirmation();
        var response = post("/api/auth/confirm-tenant", confirmation.cookie(), Map.of("tenant_id", confirmation.selected()));
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(SessionDigest.hash(cookie(response))).isEqualTo(SessionDigest.hash(confirmation.cookie()));
        assertThat(ssoCount()).isOne();
        assertThat(jdbc.queryForObject("SELECT absolute_expires_at FROM iam_sso_session WHERE session_hash=?",
                Timestamp.class, SessionDigest.hash(confirmation.cookie()))).isEqualTo(Timestamp.from(clock.instant().plusSeconds(60)));
        var request = new MockHttpServletRequest();
        request.setCookies(new Cookie(PortalSession.COOKIE, confirmation.cookie()));
        var saved = flows.read(request, false, portal).pending();
        assertThat(saved.next()).isEqualTo("CONTINUE");
        assertThat(saved.tenant()).isEqualTo(confirmation.selected());
    }

    @Test
    void ssoConfirmationRejectsExpiryDuringSelection() throws Exception {
        var confirmation = beginSsoConfirmation();
        clock.advance(Duration.ofMinutes(1));
        try {
            assertConfirmationRejected(confirmation);
        } finally {
            clock.advance(Duration.ofMinutes(-1));
        }
    }

    @Test
    void ssoConfirmationRejectsSingleSessionLogoutDuringSelection() throws Exception {
        var confirmation = beginSsoConfirmation();
        assertThat(post("/api/auth/logout", confirmation.cookie(), Map.of()).statusCode()).isEqualTo(204);
        assertConfirmationRejected(confirmation);
    }

    private record Confirmation(String cookie, UUID selected) {}

    private Confirmation beginSsoConfirmation() throws Exception {
        UUID selected = tenantAdmin();
        var sso = portal.create(account, 1);
        // 进入确认页时原 SSO 仅剩一分钟，早于五分钟预会话到期。
        jdbc.update("""
                UPDATE iam_sso_session SET created_at=created_at - interval '23 hours 59 minutes',
                    idle_expires_at=last_seen_at + interval '1 minute', absolute_expires_at=last_seen_at + interval '1 minute'
                WHERE session_hash=?
                """, sso.identity().hash());
        flows.attach(sso.cookie(), new PortalFlowStore.Pending(parameters("tenant"), account, 1L,
                "CONFIRM_TENANT", null, false, clock.instant().plusSeconds(300), PortalFlowStore.Source.SSO));
        return new Confirmation(sso.cookie(), selected);
    }

    private void assertConfirmationRejected(Confirmation confirmation) throws Exception {
        var response = post("/api/auth/confirm-tenant", confirmation.cookie(), Map.of("tenant_id", confirmation.selected()));
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).contains("SESSION_REVOKED");
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(ssoCount()).isOne();
    }

    private int ssoCount() {
        return jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account);
    }

    @Test
    void successfulAuditUsesOnlyTheVerifiedTenant() throws Exception {
        UUID business = tenant("MEMBER", 0);
        assertThat(login("business", phone, password).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_audit_log WHERE actor_id=? AND action='LOGIN'",
                UUID.class, account)).isEqualTo(business);
    }

    @Test
    void adminLoginAuditsOnlyTheDedicatedTenant() throws Exception {
        UUID selected = tenantAdmin();
        assertThat(login("tenant", username, password).body()).contains("CONTINUE");
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_audit_log WHERE actor_id=? AND action='LOGIN'",
                UUID.class, account)).isEqualTo(selected);
    }

    @Test
    void confirmationCannotCreateSsoAfterWaitingPastPendingDeadline() throws Exception {
        var selected = tenantAdmin();
        String pending = legacyConfirmation();
        var initial = clock.instant();
        try (var worker = Executors.newSingleThreadExecutor()) {
            var confirm = new TransactionTemplate(manager).execute(tx -> {
                jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", row -> {}, "iam:account:ver:" + account);
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var result = worker.submit(() -> post("/api/auth/confirm-tenant", pending, Map.of("tenant_id", selected)));
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                clock.advance(Duration.ofMinutes(5));
                return result;
            });
            var response = confirm.get(15, TimeUnit.SECONDS);
            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
            assertThat(ssoCount()).isZero();
        } finally {
            clock.advance(Duration.between(clock.instant(), initial));
        }
    }

    @Test
    void forcedPasswordUsesOnlyPendingSessionAndSuperAdminCannotUseApplicationChange() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        var response = login("platform", username, password);
        assertThat(response.body()).contains("CHANGE_PASSWORD");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account)).isZero();
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_SUPER_ADMIN' WHERE account_id=?", account);
        assertThat(login("platform", username, password).body()).contains("FORBIDDEN_ADMIN_SCOPE");
    }

    @Test
    void failedPasswordLimitSurvivesSuccessfulAttemptsAndAliases() throws Exception {
        tenant("MEMBER", 0);
        for (int i = 0; i < 2; i++) assertThat(login("business", phone, "wrong").statusCode()).isEqualTo(401);
        for (int i = 0; i < 6; i++) assertThat(login("business", phone, password).statusCode()).isEqualTo(200);
        jdbc.update("UPDATE iam_account SET username=?,platform_role='PLATFORM_ADMIN' WHERE account_id=?", "alias_" + phone, account);
        for (int i = 0; i < 3; i++) assertThat(login("platform", " ALIAS_" + phone + " ", "wrong").statusCode()).isEqualTo(401);
        var limited = login("business", phone, password);
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).isPresent();
        assertThat(redis.keys("iam:limit:login:*")).allMatch(key -> !key.contains(phone));
    }

    @Test
    void sourceLimitIncludesUnknownAndInvalidIdentifiers() throws Exception {
        for (int i = 0; i < 6; i++) assertThat(login("business", "unknown_" + i, "wrong").statusCode()).isEqualTo(401);
        assertThat(login("business", phone, password).statusCode()).isEqualTo(429);
    }

    @Test
    void rejectsCrossOriginMissingCsrfAndExtraFields() throws Exception {
        var start = flows.start(parameters("business"));
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/login"))
                .header("Cookie", "__Host-iam=" + start.cookie()).header("Origin", "https://evil.test")
                .header("X-CSRF-Token", start.csrfToken()).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(Map.of("identifier", phone, "password", password)))).build();
        assertThat(http.send(request, HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(403);
        assertThat(post("/api/auth/login", start.cookie(), Map.of("identifier", phone, "password", password, "client_id", web.getClientId())).statusCode()).isEqualTo(400);
    }

    @Test
    void businessPreferenceUsesStableOrderAndFallbackAndNeverWritesOnDenial() {
        UUID later = tenant("MEMBER", 3);
        UUID first = tenant("MEMBER", 0);
        var client = authorization.request(parameters("business"));
        assertThat(authorization.select(account, 1, client, null).tenant()).isEqualTo(first);
        jdbc.update("INSERT INTO iam_recent_tenant(account_id,product_id,tenant_id) VALUES (?,?,?)", account, product, later);
        assertThat(authorization.select(account, 1, client, null).tenant()).isEqualTo(later);
        jdbc.update("UPDATE iam_tenant SET status='DISABLED' WHERE tenant_id=?", later);
        var fallback = authorization.select(account, 1, client, null);
        assertThat(fallback.tenant()).isEqualTo(first);
        assertThat(fallback.fallback()).isTrue();
        assertThatThrownBy(() -> authorization.select(account, 1, client, later)).isInstanceOf(BusinessException.class).hasMessage("ACCESS_DENIED");
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?", UUID.class, account, product)).isEqualTo(later);
    }

    @Test
    void invalidCallbackAndScopeNeverCreatePendingSession() {
        var parameters = parameters("business");
        parameters.put("redirect_uri", "https://evil.test");
        assertThatThrownBy(() -> flows.start(parameters)).isInstanceOf(BusinessException.class).hasMessage("INVALID_REDIRECT_URI");
        parameters.put("redirect_uri", "https://app.test/callback");
        parameters.put("scope", "openid platform");
        assertThatThrownBy(() -> flows.start(parameters)).isInstanceOf(BusinessException.class).hasMessage("INVALID_REQUEST");
    }
}
