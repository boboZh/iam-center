package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.identity.AccountPasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.iam.support.Memberships.current;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@ActiveProfiles("dev")
class WebSasIT extends WebAuthFixture {
    @Autowired MockSmsGateway gateway;
    @Autowired SasAuthorizationStore authorizations;
    @Autowired PlatformTransactionManager manager;
    private final String verifier = "v".repeat(43);

    @Test
    void malformedContentTypeReturnsOAuthBadRequest() throws Exception {
        int before = tokenAudits();
        var response = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/token"))
                .header("Authorization", "Basic eA==").header("Content-Type", "broken")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=authorization_code")).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
        assertThat(json.readTree(response.body()).path("error").asText()).isEqualTo("invalid_request");
        assertThat(json.readTree(response.body()).path("code").asText()).isEqualTo("INVALID_REQUEST");
        assertAuditedRejection(before, response, 400);
    }

    @Test
    void missingBasicIsAuditedBeforeTheErrorResponse() throws Exception {
        int before = tokenAudits();
        var response = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/token"))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("WWW-Authenticate")).contains("Basic");
        assertAuditedRejection(before, response, 401);
    }

    private HttpResponse<String> authorize(Map<String, String> params, String cookie) throws Exception {
        return authorize(params, cookie, null);
    }

    private HttpResponse<String> authorize(Map<String, String> params, String cookie, String agent) throws Exception {
        String query = params.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(java.util.stream.Collectors.joining("&"));
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/authorize?" + query));
        if (cookie != null) request.header("Cookie", "__Host-iam=" + cookie);
        if (agent != null) request.header("User-Agent", agent);
        return http.send(request.GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private String code(Map<String, String> params, String cookie) throws Exception {
        return authorizationCode(authorize(params, cookie));
    }

    private String authorizationCode(HttpResponse<String> response) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(302);
        URI callback = URI.create(response.headers().firstValue("Location").orElseThrow());
        assertThat(callback.getHost()).isEqualTo("app.test");
        return callbackCode(callback);
    }

    private String callbackCode(URI callback) {
        return java.util.Arrays.stream(callback.getRawQuery().split("&")).filter(p -> p.startsWith("code="))
                .map(p -> java.net.URLDecoder.decode(p.substring(5), StandardCharsets.UTF_8)).findFirst().orElseThrow();
    }

    private Map<String, String> params() throws Exception {
        var params = parameters("business");
        params.put("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
                .digest(verifier.getBytes(StandardCharsets.US_ASCII))));
        return params;
    }

    private Map<String, String> grant(String code, String proof) {
        return Map.of("grant_type", "authorization_code", "code", code, "redirect_uri", "https://app.test/callback", "code_verifier", proof);
    }

    @Test
    void authorizationUsesOnlyThePortalSession() throws Exception {
        tenant("MEMBER", 0);
        var response = authorize(params(), portal.create(account, 1).cookie());
        authorizationCode(response);
        assertThat(response.headers().allValues("Set-Cookie")).noneMatch(value -> value.startsWith("JSESSIONID="));
    }

    @Test
    void sasScopeDenialAuditsOnceAndPreservesState() throws Exception {
        var target = tenant("MEMBER", 0);
        var request = params();
        request.put("scope", "openid ");
        var response = authorize(request, portal.create(account, 1).cookie());
        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location").orElseThrow())
                .startsWith(request.get("redirect_uri") + "?")
                .contains("error=invalid_scope", "state=" + request.get("state")).doesNotContain("code=");
        assertThat(jdbc.queryForMap("""
                SELECT result,tenant_id,summary FROM iam_audit_log WHERE actor_id=? AND action='WEB_AUTHORIZE'
                """, account)).containsEntry("result", "FAILURE").containsEntry("tenant_id", target)
                .containsEntry("summary", "INVALID_REQUEST");
    }

    @Test
    void encodedAuthorizationNamesKeepOriginalStateAndNonce() throws Exception {
        tenant("MEMBER", 0);
        var request = params();
        String query = request.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(java.util.stream.Collectors.joining("&"))
                .replace("state=", "%73tate=").replace("nonce=", "n%6Fnce=");
        var response = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/authorize?" + query))
                .header("Cookie", "__Host-iam=" + portal.create(account, 1).cookie()).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.headers().firstValue("Location").orElseThrow()).contains("state=" + request.get("state"));
        var exchange = token(grant(authorizationCode(response), verifier), clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        var id = com.nimbusds.jwt.SignedJWT.parse(json.readTree(exchange.body()).get("id_token").asText());
        assertThat(id.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo(request.get("nonce"));
    }

    @Test
    void encodedTokenPathReturnsAnAuditedOAuthFailure() throws Exception {
        int before = tokenAudits();
        var response = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/%74oken"))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        assertThat(json.readTree(response.body()).path("error").asText()).isEqualTo("invalid_client");
        assertAuditedRejection(before, response, 401);
    }

    @Test
    void encodedTokenPathSupportsExchangeAndRefresh() throws Exception {
        tenant("MEMBER", 0);
        var raw = code(params(), portal.create(account, 1).cookie());
        var exchange = tokenAt("/oauth2/%74oken", grant(raw, verifier), web.getClientId(), clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        var refresh = json.readTree(exchange.body()).get("refresh_token").asText();
        var rotated = tokenAt("/oauth2/%74oken", Map.of("grant_type", "refresh_token", "refresh_token", refresh),
                web.getClientId(), clientSecret);
        assertThat(rotated.statusCode()).isEqualTo(200);
    }

    @Test
    void deniedSsoAuthorizationAuditsTheVerifiedAccountBeforeResponding() throws Exception {
        for (String entry : java.util.List.of("business", "platform")) {
            if (entry.equals("platform")) platformAccount(null);
            var session = portal.create(account, 1);
            String reason = entry.equals("platform") ? "FORBIDDEN_ADMIN_SCOPE" : "NO_AVAILABLE_TENANT";
            var response = authorize(parameters(entry), session.cookie());
            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(response.body()).contains(reason);
            assertThat(jdbc.queryForMap("""
                    SELECT action,target,tenant_id,result,summary FROM iam_audit_log
                    WHERE actor_id=? AND action='WEB_AUTHORIZE' AND summary=?
                    """, account, reason)).containsEntry("target", "oauth2_authorize")
                    .containsEntry("tenant_id", null).containsEntry("result", "FAILURE");
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=?", Integer.class, account)).isEqualTo(2);
    }

    @Test
    void exchangeAndRefreshPreserveLastValidJwtSecond() throws Exception {
        var tenant = tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        var deadline = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).plusSeconds(2);
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(deadline), tenant);
        var initial = clock.instant();
        try {
            clock.advance(Duration.between(initial, deadline.minusMillis(250)));
            var exchange = token(grant(code, verifier), clientSecret);
            assertThat(exchange.statusCode()).isEqualTo(200);
            String refresh = json.readTree(exchange.body()).get("refresh_token").asText();
            var rotated = token(Map.of("grant_type", "refresh_token", "refresh_token", refresh), clientSecret);
            for (var response : java.util.List.of(exchange, rotated)) {
                assertThat(response.statusCode()).isEqualTo(200);
                var body = json.readTree(response.body());
                assertThat(body.path("expires_in").asLong()).isOne();
                var claims = com.nimbusds.jwt.SignedJWT.parse(body.get("access_token").asText()).getJWTClaimsSet();
                assertThat(claims.getExpirationTime().toInstant()).isEqualTo(deadline);
            }
        } finally {
            clock.advance(Duration.between(clock.instant(), initial));
        }
    }

    // 持有真实行锁，等兑换事务进入指定等待点再提交变更，避免靠固定延迟制造竞争。
    private HttpResponse<String> exchangeWhileLocked(String code, Runnable lock, Runnable beforeCommit) throws Exception {
        try (var worker = Executors.newSingleThreadExecutor()) {
            var exchange = new TransactionTemplate(manager).execute(tx -> {
                lock.run();
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var result = worker.submit(() -> token(grant(code, verifier), clientSecret));
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                beforeCommit.run();
                return result;
            });
            return exchange.get(15, TimeUnit.SECONDS);
        }
    }

    private void assertExchangeRolledBack(String code, HttpResponse<String> response, String reason) throws Exception {
        assertThat(response.statusCode()).isEqualTo(400);
        var error = json.readTree(response.body());
        assertThat(error.path("error").asText()).isEqualTo("invalid_grant");
        assertThat(error.path("code").asText()).isEqualTo(reason);
        var saved = authorizations.findByToken(code, new OAuth2TokenType("code"));
        assertThat(saved.getToken(OAuth2AuthorizationCode.class).isInvalidated()).isFalse();
        assertThat(saved.getAccessToken()).isNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='WEB_EXCHANGE' AND result='FAILURE' AND summary=?
                """, Integer.class, account, reason)).isOne();
    }

    @Test
    void exchangeRollsBackWhenSubscriptionExpiresDuringPreferenceWrite() throws Exception {
        var tenant = tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        var start = clock.instant();
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(start.plusSeconds(5)), tenant);
        try {
            var response = exchangeWhileLocked(code,
                    () -> jdbc.execute("LOCK TABLE iam_recent_tenant IN SHARE MODE"),
                    () -> clock.advance(Duration.ofSeconds(5)));
            assertExchangeRolledBack(code, response, "PRODUCT_NOT_SUBSCRIBED");
        } finally {
            clock.advance(Duration.between(clock.instant(), start));
        }
    }

    @Test
    void subscriptionExpiryWhileWaitingForSigningKeyRollsBackExchange() throws Exception {
        var tenant = tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        var initial = clock.instant();
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(initial.plusSeconds(5)), tenant);
        try {
            var response = exchangeWhileLocked(code,
                    () -> jdbc.queryForObject("SELECT kid FROM iam_jwk_key WHERE status='ACTIVE' FOR UPDATE", String.class),
                    () -> clock.advance(Duration.ofSeconds(5)));
            assertExchangeRolledBack(code, response, "PRODUCT_NOT_SUBSCRIBED");
        } finally {
            clock.advance(Duration.between(clock.instant(), initial));
        }
    }

    @Test
    void callbackRemovalCommittedBeforeClientLockPreventsExchange() throws Exception {
        tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        var response = exchangeWhileLocked(code,
                () -> jdbc.update("UPDATE oauth2_registered_client SET redirect_uris=? WHERE id=?",
                        "https://app.test/replacement", web.getId()),
                () -> {});
        assertExchangeRolledBack(code, response, "INVALID_REDIRECT_URI");
    }

    private int tokenAudits() {
        return jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE action IN ('WEB_TOKEN','WEB_EXCHANGE','REFRESH')
                """, Integer.class);
    }

    @Test
    void callbackRemovalWhileAuthorizationWaitsNeverRedirectsOrPersistsCode() throws Exception {
        var tenant = tenant("MEMBER", 0);
        var session = portal.create(account, 1);
        var parameters = params();
        try (var worker = Executors.newSingleThreadExecutor()) {
            var pending = new TransactionTemplate(manager).execute(tx -> {
                jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", row -> {}, "iam:tenant:" + tenant);
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var result = worker.submit(() -> authorize(parameters, session.cookie()));
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                jdbc.update("UPDATE oauth2_registered_client SET redirect_uris=? WHERE id=?", "https://app.test/new", web.getId());
                return result;
            });
            var rejected = pending.get(15, TimeUnit.SECONDS);
            assertThat(rejected.statusCode()).isEqualTo(400);
            assertThat(rejected.headers().firstValue("Location")).isEmpty();
            assertThat(rejected.body()).contains("INVALID_REDIRECT_URI");
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization WHERE registered_client_id=?", Integer.class, web.getId())).isZero();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='WEB_AUTHORIZE' AND result='FAILURE'
                """, Integer.class, account)).isOne();
    }

    @Test
    void authorizationIsAuditedOnceBeforeExchangeWithTrustedTenant() throws Exception {
        var tenant = tenant("MEMBER", 0);
        String raw = code(params(), portal.create(account, 1).cookie());
        var row = jdbc.queryForMap("""
                SELECT tenant_id,target,result,summary FROM iam_audit_log WHERE actor_id=? AND action='WEB_AUTHORIZE'
                """, account);
        assertThat(row).containsEntry("tenant_id", tenant).containsEntry("target", "oauth2_authorize")
                .containsEntry("result", "SUCCESS").containsEntry("summary", null);
        assertThat(token(grant(raw, verifier), clientSecret).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='WEB_AUTHORIZE'",
                Integer.class, account)).isOne();
    }

    @Test
    void webSessionKeepsBrowserCategoryWithoutSavingTheUserAgent() throws Exception {
        tenant("MEMBER", 0);
        var session = portal.create(account, 1);
        for (var device : Map.of("Android", "MOBILE", "X11", "DESKTOP").entrySet()) {
            var raw = authorizationCode(authorize(params(), session.cookie(), device.getKey() + " BrowserMarker"));
            assertThat(token(grant(raw, verifier), clientSecret).statusCode()).isEqualTo(200);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND device_info=?",
                    Integer.class, account, device.getValue())).isOne();
        }
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM oauth2_authorization WHERE registered_client_id=? AND attributes LIKE '%BrowserMarker%'
                """, Integer.class, web.getId())).isZero();
    }

    private void assertAuditedRejection(int before, HttpResponse<String> response, int status) throws Exception {
        assertThat(response.statusCode()).isEqualTo(status);
        // 响应返回后立即查库，不能依赖轮询等到过滤器退出。
        assertThat(tokenAudits()).isEqualTo(before + 1);
        var row = jdbc.queryForMap("""
                SELECT actor_id,service_id,tenant_id,action,target,result,summary,request_id
                FROM iam_audit_log WHERE action='WEB_TOKEN' ORDER BY created_at DESC LIMIT 1
                """);
        assertThat(row).containsEntry("action", "WEB_TOKEN").containsEntry("target", "oauth2_token")
                .containsEntry("result", "FAILURE").containsEntry("actor_id", null)
                .containsEntry("service_id", null).containsEntry("tenant_id", null)
                .containsEntry("summary", json.readTree(response.body()).get("code").asText());
        assertThat(row.get("request_id")).isNotNull();
    }

    @Test
    void tokenPreflightAndAuthenticationRejectionsAreAuditedWithoutDuplicates() throws Exception {
        tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        var grant = grant(code, verifier);
        assertAuditedRejection(tokenAudits(), token(grant, "wrong"), 401);
        assertAuditedRejection(tokenAudits(), token(grant(code, "w".repeat(43)), clientSecret), 400);
        assertAuditedRejection(tokenAudits(), token(grant("unknown", verifier), clientSecret), 400);
        assertAuditedRejection(tokenAudits(), token(grant, "iam-admin-web", IAM_ADMIN_BFF_CLIENT_SECRET), 400);
        assertAuditedRejection(tokenAudits(), token(Map.of("grant_type", "authorization_code"), clientSecret), 400);

        int before = tokenAudits();
        var exchange = token(grant, clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        assertThat(tokenAudits()).isEqualTo(before + 1);
        String refresh = json.readTree(exchange.body()).get("refresh_token").asText();
        var rotation = Map.of("grant_type", "refresh_token", "refresh_token", refresh);
        assertAuditedRejection(tokenAudits(), token(rotation, "wrong"), 401);
        before = tokenAudits();
        assertThat(token(rotation, clientSecret).statusCode()).isEqualTo(200);
        assertThat(tokenAudits()).isEqualTo(before + 1);
        assertThat(token(rotation, clientSecret).statusCode()).isEqualTo(400);
        assertThat(tokenAudits()).isEqualTo(before + 2);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE target=? OR summary LIKE ? OR summary LIKE ?
                """, Integer.class, code, "%" + code + "%", "%" + refresh + "%")).isZero();
    }

    @Test
    void unauthenticatedRequestCreatesPreSessionAndInvalidCallbackNeverRedirects() throws Exception {
        var params = params();
        var response = authorize(params, null);
        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location")).contains("https://iam.test/login");
        assertThat(response.headers().firstValue("Set-Cookie")).isPresent();
        params.put("redirect_uri", "https://evil.test");
        response = authorize(params, null);
        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.headers().firstValue("Location")).isEmpty();
    }

    // 模拟 Portal 在服务端取得预会话信息后的写操作，使用 HTTP 响应下发的值，不自行生成 CSRF。
    private HttpResponse<String> portalWrite(HttpResponse<String> previous, String path, Object body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Cookie", "__Host-iam=" + cookie(previous)).header("Origin", "https://iam.test")
                .header("X-CSRF-Token", previous.headers().firstValue("X-CSRF-Token").orElseThrow())
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body))).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> passwordLogin(Map<String, String> request) throws Exception {
        var start = authorize(request, null);
        assertThat(start.statusCode()).isEqualTo(302);
        assertThat(start.headers().firstValue("Location")).contains("https://iam.test/login");
        String identifier = "openid".equals(request.get("scope")) ? phone : username;
        var login = portalWrite(start, "/api/auth/login", Map.of("identifier", identifier, "password", password));
        assertThat(login.statusCode()).isEqualTo(200);
        assertThat(cookie(login)).isNotEqualTo(cookie(start));
        assertThat(get("/api/iam/me", null, cookie(start)).statusCode()).isEqualTo(401);
        return login;
    }

    private HttpResponse<String> smsLogin(Map<String, String> request) throws Exception {
        var start = authorize(request, null);
        assertThat(start.headers().firstValue("Location")).contains("https://iam.test/login");
        assertThat(portalWrite(start, "/api/auth/sms/send", Map.of("purpose", "LOGIN", "phone", phone))
                .statusCode()).isEqualTo(204);
        return portalWrite(start, "/api/auth/login/sms",
                Map.of("phone", phone, "code", gateway.take(phone, SmsPurpose.LOGIN)));
    }

    private HttpResponse<String> businessLogin(Map<String, String> request, String method) throws Exception {
        var login = "PASSWORD".equals(method) ? passwordLogin(request) : smsLogin(request);
        assertThat(login.statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT authentication_method FROM iam_sso_session WHERE account_id=?",
                String.class, account)).isEqualTo(method);
        return login;
    }

    @ParameterizedTest
    @ValueSource(strings = {"PASSWORD", "SMS_CODE"})
    void redirectedBusinessLoginThroughExchangeSwitchLogoutAndNextSsoLogin(String method) throws Exception {
        var initial = tenant("MEMBER", 0);
        var target = tenant("MEMBER", 1);
        var request = params();
        var login = businessLogin(request, method);
        assertThat(json.readTree(login.body()).get("next").asText()).isEqualTo("CONTINUE");
        var callback = authorize(request, cookie(login));
        var location = callback.headers().firstValue("Location").orElseThrow();
        assertThat(location).contains("state=" + request.get("state")).doesNotContain("access_token", "refresh_token");
        var exchange = token(grant(authorizationCode(callback), verifier), clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        var body = json.readTree(exchange.body());
        assertThat(body.get("tenant_id").asText()).isEqualTo(initial.toString());
        var id = com.nimbusds.jwt.SignedJWT.parse(body.get("id_token").asText()).getJWTClaimsSet();
        assertThat(id.getStringClaim("nonce")).isEqualTo(request.get("nonce"));
        String at = body.get("access_token").asText();
        var me = json.readTree(get("/api/iam/me", at, null).body());
        assertThat(me.get("tenants").size()).isEqualTo(2);
        var switched = switchTenant(at, target);
        assertThat(switched.statusCode()).isEqualTo(200);
        String nextAt = json.readTree(switched.body()).get("access_token").asText();
        assertThat(json.readTree(get("/api/iam/me", nextAt, null).body()).get("tenant_id").asText()).isEqualTo(target.toString());
        assertThat(json.readTree(get("/api/iam/me", at, null).body()).get("tenant_id").asText()).isEqualTo(initial.toString());
        assertThat(bearerPost("/api/auth/logout", nextAt, "").statusCode()).isEqualTo(204);
        assertThat(get("/api/iam/me", nextAt, null).statusCode()).isEqualTo(401);
        assertThat(get("/api/iam/me", at, null).statusCode()).isEqualTo(200);
        var next = token(grant(code(params(), cookie(login)), verifier), clientSecret);
        assertThat(json.readTree(next.body()).get("tenant_id").asText()).isEqualTo(target.toString());
        assertThat(portalWrite(login, "/api/auth/logout", Map.of()).statusCode()).isEqualTo(204);
        assertThat(authorize(params(), cookie(login)).headers().firstValue("Location")).contains("https://iam.test/login");
    }

    @ParameterizedTest
    @ValueSource(strings = {"PASSWORD", "SMS_CODE"})
    void onlyAvailableTenantRefreshAndGlobalLogout(String method) throws Exception {
        var tenant = tenant("MEMBER", 0);
        var request = params();
        var login = businessLogin(request, method);
        var exchange = token(grant(code(request, cookie(login)), verifier), clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        var body = json.readTree(exchange.body());
        assertThat(body.get("tenant_id").asText()).isEqualTo(tenant.toString());
        assertThat(body.get("tenant_fallback").booleanValue()).isFalse();
        var rotation = token(Map.of("grant_type", "refresh_token", "refresh_token", body.get("refresh_token").asText()), clientSecret);
        assertThat(rotation.statusCode()).isEqualTo(200);
        var rotated = json.readTree(rotation.body());
        assertThat(rotated.get("refresh_token")).isNotEqualTo(body.get("refresh_token"));
        for (var response : java.util.List.of(body, rotated)) {
            assertThat(response.path("membership_id").asText()).isEqualTo(current(jdbc, account, tenant).id().toString());
            assertThat(response.path("membership_version").asLong()).isOne();
        }
        var other = token(grant(code(params(), cookie(login)), verifier), clientSecret);
        assertThat(other.statusCode()).isEqualTo(200);
        assertThat(portalWrite(login, "/api/auth/logout-all", Map.of()).statusCode()).isEqualTo(204);
        for (var session : java.util.List.of(rotated, json.readTree(other.body()))) {
            assertThat(get("/api/iam/me", session.get("access_token").asText(), null).statusCode()).isEqualTo(401);
            var rejected = token(Map.of("grant_type", "refresh_token", "refresh_token", session.get("refresh_token").asText()),
                    clientSecret);
            assertThat(rejected.statusCode()).isEqualTo(400);
            assertThat(rejected.body()).contains("invalid_grant");
        }
        assertThat(authorize(params(), cookie(login)).headers().firstValue("Location")).contains("https://iam.test/login");
    }

    @ParameterizedTest
    @ValueSource(strings = {"PASSWORD", "SMS_CODE"})
    void unavailablePreferenceFallsBackAtExchangeAndFailedSwitchPreservesContext(String method) throws Exception {
        var first = tenant("MEMBER", 0);
        var previous = tenant("MEMBER", 1);
        insertPreference(product, previous);
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", previous);
        var request = params();
        var login = businessLogin(request, method);
        String code = code(request, cookie(login));
        String recent = "SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?";
        assertThat(jdbc.queryForObject(recent, java.util.UUID.class, account, product)).isEqualTo(previous);
        var exchange = token(grant(code, verifier), clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        var body = json.readTree(exchange.body());
        assertThat(body.get("tenant_id").asText()).isEqualTo(first.toString());
        assertThat(body.get("tenant_fallback").booleanValue()).isTrue();
        String at = body.get("access_token").asText();
        assertThat(switchTenant(at, previous).statusCode()).isEqualTo(403);
        assertThat(get("/api/iam/me", at, null).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject(recent, java.util.UUID.class, account, product)).isEqualTo(first);
    }

    @Test
    void managementAuthorizationBindsOnlyTenantWithoutSubscription() throws Exception {
        var selected = tenantAdmin();
        jdbc.update("DELETE FROM iam_tenant_subscription WHERE tenant_id=?", selected);
        var request = parameters("tenant");
        request.put("code_challenge", params().get("code_challenge"));
        var login = passwordLogin(request);
        assertThat(json.readTree(login.body()).get("next").asText()).isEqualTo("CONTINUE");
        var callback = authorize(request, cookie(login));
        var uri = URI.create(callback.headers().firstValue("Location").orElseThrow());
        assertThat(uri.toString()).startsWith(request.get("redirect_uri") + "?").contains("state=" + request.get("state"));
        var exchange = token(Map.of("grant_type", "authorization_code", "code", callbackCode(uri),
                "redirect_uri", request.get("redirect_uri"), "code_verifier", verifier),
                request.get("client_id"), IAM_ADMIN_BFF_CLIENT_SECRET);
        assertThat(exchange.statusCode()).isEqualTo(200);
        var body = json.readTree(exchange.body());
        assertThat(body.get("tenant_id").asText()).isEqualTo(selected.toString());
        assertThat(body.has("tenant_fallback")).isFalse();
        assertThat(body.has("membership_id") || body.has("membership_version")).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
    }

    @Test
    void smsSsoCanContinueBusinessButBothAdminEntriesRequireDedicatedPasswords() throws Exception {
        tenant("TENANT_ADMIN", 0);
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN' WHERE account_id=?", account);
        var request = params();
        var login = smsLogin(request);
        assertThat(login.statusCode()).isEqualTo(200);
        assertThat(code(request, cookie(login))).isNotBlank();
        for (String entry : java.util.List.of("platform", "tenant")) {
            var restart = authorize(parameters(entry), cookie(login));
            assertThat(restart.headers().firstValue("Location")).contains("https://iam.test/login");
            assertThat(cookie(restart)).isNotEqualTo(cookie(login));
            assertThat(portalWrite(restart, "/api/auth/login", Map.of("identifier", phone, "password", password))
                    .statusCode()).isEqualTo(401);
        }
    }

    @Test
    void tenantAdministratorMustReauthenticateNonPasswordSessionsAndCompleteForcedChange() throws Exception {
        tenantAdmin();
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> portal.create(account, 1, java.time.Instant.MAX,
                PortalFlowStore.Source.SMS_CODE)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        var session = portal.create(account, 1);
        for (String method : java.util.List.of("UNKNOWN", "SMS_CODE", "INVITATION")) {
            jdbc.update("UPDATE iam_sso_session SET authentication_method=? WHERE session_hash=?", method, session.identity().hash());
            var restart = authorize(parameters("tenant"), session.cookie());
            assertThat(restart.headers().firstValue("Location")).contains("https://iam.test/login");
            assertThat(cookie(restart)).isNotEqualTo(session.cookie());
        }
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        var request = parameters("tenant");
        var restart = authorize(request, session.cookie());
        var passwordStep = portalWrite(restart, "/api/auth/login", Map.of("identifier", username, "password", password));
        assertThat(passwordStep.body()).contains("CHANGE_PASSWORD");
        assertThat(authorize(request, cookie(passwordStep)).headers().firstValue("Location"))
                .contains("https://iam.test/change-password");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account))
                .isOne();
    }

    @Test
    void managementRequiresMatchingPasswordSsoEvenWhenLegacyRolesExist() throws Exception {
        tenant("TENANT_ADMIN", 0);
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN' WHERE account_id=?", account);
        var personal = portal.create(account, 1);
        for (String entry : java.util.List.of("platform", "tenant")) {
            assertThat(authorize(parameters(entry), personal.cookie()).headers().firstValue("Location"))
                    .contains("https://iam.test/login");
        }
        platformAccount("PLATFORM_ADMIN");
        var dedicated = portal.create(account, 1);
        assertThat(authorize(params(), dedicated.cookie()).headers().firstValue("Location")).contains("https://iam.test/login");
        for (String method : java.util.List.of("UNKNOWN", "SMS_CODE", "INVITATION")) {
            jdbc.update("UPDATE iam_sso_session SET authentication_method=? WHERE session_hash=?", method, dedicated.identity().hash());
            assertThat(authorize(parameters("platform"), dedicated.cookie()).headers().firstValue("Location"))
                    .contains("https://iam.test/login");
        }
    }

    @Test
    void managementCodeRechecksAccountTypeAndPasswordSessionAtExchange() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        var request = parameters("platform");
        request.put("code_challenge", params().get("code_challenge"));
        var login = passwordLogin(request);
        var redirect = authorize(request, cookie(login));
        String code = callbackCode(URI.create(redirect.headers().firstValue("Location").orElseThrow()));
        var grant = Map.of("grant_type", "authorization_code", "code", code,
                "redirect_uri", request.get("redirect_uri"), "code_verifier", verifier);
        jdbc.update("UPDATE iam_sso_session SET authentication_method='UNKNOWN' WHERE account_id=?", account);
        assertExchangeRolledBack(code, token(grant, request.get("client_id"), IAM_ADMIN_BFF_CLIENT_SECRET), "SESSION_REVOKED");
        jdbc.update("UPDATE iam_sso_session SET authentication_method='PASSWORD' WHERE account_id=?", account);
        jdbc.update("UPDATE iam_account SET account_type='PERSONAL',phone=? WHERE account_id=?", phone, account);
        assertExchangeRolledBack(code, token(grant, request.get("client_id"), IAM_ADMIN_BFF_CLIENT_SECRET), "FORBIDDEN_ADMIN_SCOPE");
    }

    @Test
    void managementPasswordChangeRequiresFreshLoginBeforeAuthorization() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        var request = parameters("platform");
        request.put("code_challenge", params().get("code_challenge"));
        var login = passwordLogin(request);
        assertThat(json.readTree(login.body()).get("next").asText()).isEqualTo("CHANGE_PASSWORD");
        assertThat(authorize(request, cookie(login)).headers().firstValue("Location")).contains("https://iam.test/change-password");
        var replacement = AccountPasswordPolicy.PLATFORM.generate();
        var changed = portalWrite(login, "/api/auth/change-password", Map.of("old_password", password, "new_password", replacement));
        assertThat(changed.statusCode()).isEqualTo(204);
        assertThat(changed.headers().firstValue("Set-Cookie")).contains(PortalSession.CLEAR);
        // 旧预会话不能再改密。浏览器遵循清除 Cookie 的响应，由未登录状态重新授权。
        var replay = portalWrite(login, "/api/auth/change-password", Map.of("old_password", replacement,
                "new_password", AccountPasswordPolicy.PERSONAL.generate()));
        assertThat(replay.statusCode()).isEqualTo(401);
        var restart = authorize(request, null);
        assertThat(restart.headers().firstValue("Location")).contains("https://iam.test/login");
        var authenticated = portalWrite(restart, "/api/auth/login", Map.of("identifier", username, "password", replacement));
        assertThat(authenticated.statusCode()).isEqualTo(200);
        assertThat(authorize(request, cookie(authenticated)).headers().firstValue("Location").orElseThrow())
                .startsWith(request.get("redirect_uri") + "?").contains("code=", "state=" + request.get("state"));
    }

    @Test
    void codeExchangeIssuesOidcAndRefreshWithNoPlainRefreshInSas() throws Exception {
        var tenant = tenant("MEMBER", 0);
        var params = params();
        var session = portal.create(account, 1);
        String code = code(params, session.cookie());
        assertThat(authorizations.findByToken(code, new org.springframework.security.oauth2.server.authorization.OAuth2TokenType("code"))).isNotNull();
        var exchange = token(grant(code, verifier), clientSecret);
        assertThat(exchange.statusCode()).as(exchange.body()).isEqualTo(200);
        var body = json.readTree(exchange.body());
        assertThat(body.path("tenant_id").asText()).isEqualTo(tenant.toString());
        assertThat(body.path("tenant_fallback").asBoolean()).isFalse();
        var id = com.nimbusds.jwt.SignedJWT.parse(body.path("id_token").asText()).getJWTClaimsSet();
        assertThat(id.getSubject()).isEqualTo(account.toString());
        assertThat(id.getAudience()).containsExactly(web.getClientId());
        assertThat(id.getStringClaim("nonce")).isEqualTo(params.get("nonce"));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization WHERE refresh_token_value IS NOT NULL", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?", java.util.UUID.class, account, product)).isEqualTo(tenant);
        var refreshed = token(Map.of("grant_type", "refresh_token", "refresh_token", body.path("refresh_token").asText()), clientSecret);
        assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
        var replay = token(Map.of("grant_type", "refresh_token", "refresh_token", body.path("refresh_token").asText()), clientSecret);
        assertThat(replay.statusCode()).isEqualTo(400);
        assertThat(replay.body()).contains("invalid_grant", "REFRESH_REPLAY_DETECTED");
        assertThat(token(grant(code, verifier), clientSecret).statusCode()).isEqualTo(400);
    }

    @Test
    void invalidVerifierOrClientSecretNeverCreatesSession() throws Exception {
        tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        var wrongProof = token(grant(code, "w".repeat(43)), clientSecret);
        assertThat(wrongProof.statusCode()).as(wrongProof.body()).isEqualTo(400);
        assertThat(wrongProof.body()).contains("INVALID_PKCE");
        assertThat(token(grant(code, verifier), "wrong").statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isZero();
    }

    @Test
    void disabledProductBlocksNewAuthorizationAndPendingCodeExchange() throws Exception {
        tenant("MEMBER", 0);
        String cookie = portal.create(account, 1).cookie();
        String code = code(params(), cookie);
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        assertThat(authorize(params(), cookie).statusCode()).isEqualTo(403);
        var rejected = token(grant(code, verifier), clientSecret);
        assertThat(rejected.statusCode()).as(rejected.body()).isEqualTo(400);
        assertThat(json.readTree(rejected.body()).path("error").asText()).isEqualTo("unauthorized_client");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {"VERSION", "REJOIN"})
    void activeButChangedMembershipCannotRedeemPriorCode(String change) throws Exception {
        var tenant = tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        if ("REJOIN".equals(change)) {
            // 授权码签发时已有引用本次任职的授权基线，离企必须保留旧行。
            jdbc.update("UPDATE iam_account_tenant SET status='REMOVED',removed_at=now() WHERE account_id=? AND tenant_id=?",
                    account,tenant);
            jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'MEMBER')",account,tenant);
        } else {
            jdbc.update("UPDATE iam_account_tenant SET membership_version=2 WHERE account_id=? AND tenant_id=?", account, tenant);
        }
        var rejected = token(grant(code, verifier), clientSecret);
        assertThat(rejected.statusCode()).isEqualTo(400);
        assertThat(rejected.body()).contains("invalid_grant");
        assertThat(jdbc.queryForList("SELECT session_id FROM iam_refresh_session WHERE account_id=?", account)).isEmpty();
        assertThat(jdbc.queryForList("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", account)).isEmpty();
    }

    @Test
    void permissionChangeAfterCodeIssuanceRequiresNewAuthentication() throws Exception {
        var tenant = tenant("MEMBER",0);
        String code = code(params(),portal.create(account,1).cookie());
        assertThat(jdbc.update("""
                UPDATE iam_authz_state SET authz_version=authz_version+1,reauth_floor=nextval('iam_authn_order')
                WHERE tenant_id=? AND product_id=?
                """,tenant,product)).isOne();
        var rejected = token(grant(code,verifier),clientSecret);
        assertThat(rejected.statusCode()).as(rejected.body()).isEqualTo(400);
        assertThat(rejected.body()).contains("invalid_grant","SESSION_REVOKED");
        assertThat(jdbc.queryForList("SELECT session_id FROM iam_refresh_session WHERE account_id=?",account)).isEmpty();
        String fresh = code(params(),portal.create(account,1).cookie());
        assertThat(token(grant(fresh,verifier),clientSecret).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT authz_version FROM iam_refresh_session WHERE account_id=?",Long.class,account))
                .isEqualTo(2);
    }

    @Test
    void revokedMembershipAfterAuthorizationCannotExchangeOrWritePreference() throws Exception {
        var tenant = tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED',membership_version=2 WHERE account_id=? AND tenant_id=?", account, tenant);
        int before = tokenAudits();
        var rejected = token(grant(code, verifier), clientSecret);
        assertThat(rejected.statusCode()).as(rejected.body()).isEqualTo(400);
        assertThat(tokenAudits()).isEqualTo(before + 1);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='WEB_EXCHANGE' AND result='FAILURE'
                """, Integer.class, account)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
    }

    @Test
    void concurrentCodeExchangeCommitsOnlyOneSession() throws Exception {
        tenant("MEMBER", 0);
        String code = code(params(), portal.create(account, 1).cookie());
        try (var workers = java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            var first = workers.submit(() -> token(grant(code, verifier), clientSecret).statusCode());
            var second = workers.submit(() -> token(grant(code, verifier), clientSecret).statusCode());
            assertThat(java.util.List.of(first.get(15, java.util.concurrent.TimeUnit.SECONDS), second.get(15, java.util.concurrent.TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 400);
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isEqualTo(1);
    }
}
