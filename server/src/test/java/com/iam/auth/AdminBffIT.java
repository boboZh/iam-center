package com.iam.auth;

import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.List;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

import com.iam.common.SessionDigest;
import com.iam.IamApplication;
import com.iam.support.AdjustableClock;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static com.iam.support.Memberships.stateKey;
import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = "iam.legacy.product-admin-enabled=true")
class AdminBffIT extends WebAuthFixture {
    private static final String SITE = "https://admin.iam.test:8443";
    private static final String PREFIX = "/bff/admin/";
    private static final String NAME = "__Host-iam-admin";
    private static final String CSRF = "X-CSRF-Token";

    private record Browser(String cookie, String csrf) {
        String key() { return "iam:bff:admin:" + SessionDigest.hash(cookie); }
        @Override public String toString() { return "Browser[REDACTED]"; }
    }

    private HttpResponse<String> bff(String method, String path, Browser browser, String origin, String body) throws Exception {
        return bffAt(port, method, path, browser, origin, body);
    }

    private HttpResponse<String> bffAt(int port, String method, String path, Browser browser, String origin, String body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + PREFIX + path));
        if (browser != null) {
            request.header("Cookie", NAME + "=" + browser.cookie());
            if (browser.csrf() != null) request.header(CSRF, browser.csrf());
        }
        if (origin != null) request.header("Origin", origin);
        if (body != null) request.header("Content-Type", "application/json");
        request.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String adminCookie(HttpResponse<String> response) {
        var cookies = response.headers().allValues("Set-Cookie");
        assertThat(cookies).hasSize(1);
        String header = cookies.getFirst();
        assertThat(header).startsWith(NAME + "=").contains("Secure", "HttpOnly", "SameSite=Lax", "Path=/").doesNotContain("Domain=");
        return header.split(";", 2)[0].substring(NAME.length() + 1);
    }

    private Browser start() throws Exception {
        var session = bff("GET", "session", null, null, null);
        assertThat(session.statusCode()).isEqualTo(200);
        assertThat(session.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(session.body()).isEqualTo("{\"authenticated\":false}");
        return new Browser(adminCookie(session), session.headers().firstValue(CSRF).orElseThrow());
    }

    private URI begin(Browser browser, String entry) throws Exception {
        var response = bff("POST", "login", browser, SITE, json.writeValueAsString(Map.of("entry", entry)));
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(response.body()).doesNotContain(IAM_ADMIN_BFF_CLIENT_SECRET, browser.cookie(), "code_verifier");
        return URI.create(json.readTree(response.body()).get("authorize").asText());
    }

    private Map<String, String> query(URI uri) {
        Map<String, String> query = new HashMap<>();
        for (String field : uri.getRawQuery().split("&")) {
            String[] pair = field.split("=", 2);
            assertThat(query.put(pair[0], URLDecoder.decode(pair[1], StandardCharsets.UTF_8))).isNull();
        }
        return query;
    }

    @ParameterizedTest @ValueSource(strings = {"platform", "tenant"})
    void createsServerOnlyS256Transaction(String entry) throws Exception {
        var browser = start();
        var first = query(begin(browser, entry));
        var uri = begin(browser, entry);
        var params = query(uri);
        assertThat(uri.toString()).startsWith("https://iam.test/oauth2/authorize?");
        assertThat(params).containsEntry("client_id", "iam-admin-web").containsEntry("response_type", "code")
                .containsEntry("redirect_uri", SITE + PREFIX + "callback").containsEntry("scope", "openid " + entry)
                .containsEntry("code_challenge_method", "S256").hasSize(8);
        for (String key : new String[]{"state", "nonce", "code_challenge"}) {
            assertThat(params.get(key)).matches("[A-Za-z0-9_-]{43}").isNotEqualTo(first.get(key));
        }
        var encoded = redis.opsForValue().get(browser.key());
        assertThat(encoded).startsWith("login:").doesNotContain(browser.cookie(), IAM_ADMIN_BFF_CLIENT_SECRET);
        var saved = json.readTree(encoded.substring(6));
        assertThat(saved.get("state").asText()).isEqualTo(params.get("state"));
        assertThat(saved.get("nonce").asText()).isEqualTo(params.get("nonce"));
        var verifier = saved.get("verifier").asText();
        assertThat(uri.toString()).doesNotContain(verifier);
        var hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        assertThat(Base64.getUrlEncoder().withoutPadding().encodeToString(hash)).isEqualTo(params.get("code_challenge"));
        assertThat(redis.getExpire(browser.key())).isBetween(1L, 300L);
        var authorize = get(uri.getRawPath() + "?" + uri.getRawQuery(), null, null);
        assertThat(authorize.statusCode()).isEqualTo(302);
        assertThat(authorize.headers().firstValue("Location")).contains("https://iam.test/login");
        assertThat(cookie(authorize)).isNotEqualTo(browser.cookie());
    }

    @Test
    void writeRequiresLiveSessionAndMatchingOriginAndCsrf() throws Exception {
        var browser = start();
        String body = "{\"entry\":\"tenant\"}";
        for (String wrong : new String[]{null, "https://iam.test", "https://admin.iam.test"}) {
            assertThat(bff("POST", "login", browser, wrong, body).statusCode()).isEqualTo(403);
        }
        for (var wrong : new Browser[]{null, new Browser(browser.cookie(), null), new Browser(browser.cookie(), start().csrf())}) {
            assertThat(bff("POST", "login", wrong, SITE, body).statusCode()).isEqualTo(403);
        }
        assertThat(redis.opsForValue().get(browser.key())).isEqualTo("pre");
        redis.delete(browser.key());
        assertThat(bff("POST", "login", browser, SITE, body).statusCode()).isEqualTo(403);
        assertThat(redis.hasKey(browser.key())).isFalse();
    }

    @Test
    void rejectsMixedEntryAndUnregisteredRedirect() throws Exception {
        var browser = start();
        for (String body : new String[]{"{}", "", "{\"entry\":\"business\"}", "{\"entry\":\"tenant\",\"entry\":\"platform\"}",
                "{\"entry\":\"tenant\",\"redirect_uri\":\"https://other.test\"}"}) {
            assertThat(bff("POST", "login", browser, SITE, body).statusCode()).as(body).isEqualTo(400);
        }
        jdbc.update("UPDATE oauth2_registered_client SET redirect_uris=? WHERE client_id='iam-admin-web'", SITE + "/other");
        try {
            var response = bff("POST", "login", browser, SITE, "{\"entry\":\"platform\"}");
            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.body()).contains("INVALID_REDIRECT_URI");
            assertThat(redis.opsForValue().get(browser.key())).isEqualTo("pre");
        } finally {
            jdbc.update("UPDATE oauth2_registered_client SET redirect_uris=? WHERE client_id='iam-admin-web'", SITE + PREFIX + "callback");
        }
    }

    private void platform() {
        platformAccount("PLATFORM_ADMIN");
    }

    private String callback(Browser browser, String entry) throws Exception {
        URI uri = begin(browser, entry);
        String path = uri.getRawPath() + "?" + uri.getRawQuery();
        var start = get(path, null, null);
        var signed = post("/api/auth/login", cookie(start), Map.of("identifier", username, "password", password));
        assertThat(signed.statusCode()).as(signed.body()).isEqualTo(200);
        var result = get(path, null, cookie(signed));
        assertThat(result.statusCode()).isEqualTo(302);
        return result.headers().firstValue("Location").orElseThrow().substring((SITE + PREFIX).length());
    }

    private Browser authenticated(String entry) throws Exception {
        Browser pre = start();
        String path = callback(pre, entry);
        var response = bff("GET", path, pre, null, null);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location")).contains("/" + entry);
        assertThat(response.body()).isEmpty();
        String cookie = adminCookie(response);
        assertThat(cookie).isNotEqualTo(pre.cookie());
        assertThat(redis.hasKey(pre.key())).isFalse();
        var current = bff("GET", "session", new Browser(cookie, null), null, null);
        assertThat(current.statusCode()).as(current.body()).isEqualTo(200);
        assertThat(current.body()).contains("\"authenticated\":true", "\"entry\":\"" + entry + "\"")
                .doesNotContain("access_token", "refresh_token", "id_token", "nonce", "sid", IAM_ADMIN_BFF_CLIENT_SECRET);
        var browser = new Browser(cookie, current.headers().firstValue(CSRF).orElseThrow());
        assertThat(browser.csrf()).isNotEqualTo(pre.csrf());
        return browser;
    }

    @ParameterizedTest @ValueSource(strings = {"platform", "tenant"})
    void exchangesRealCodeAndRotatesBrowserSession(String entry) throws Exception {
        if ("platform".equals(entry)) platform();
        else tenantAdmin();
        var browser = authenticated(entry);
        String encoded = redis.opsForValue().get(browser.key());
        // 随机密文的 Base64URL 文本可能碰巧包含 eyJ，检查整体格式和解码后的明文字段。
        assertThat(encoded).matches("session:[A-Za-z0-9_-]+").doesNotContain(account.toString(), browser.cookie());
        byte[] sealed = java.util.Base64.getUrlDecoder().decode(encoded.substring("session:".length()));
        assertThat(new String(sealed, java.nio.charset.StandardCharsets.ISO_8859_1))
                .doesNotContain("\"access\"", "\"refresh\"", account.toString(), browser.cookie())
                .doesNotMatch("(?s).*eyJ[A-Za-z0-9_-]+[.]eyJ[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+.*");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND audience='IAM_ADMIN'",
                Integer.class, account)).isOne();
        var other = start();
        redis.opsForValue().set(other.key(), encoded);
        assertThat(bff("GET", "session", other, null, null).statusCode()).isEqualTo(401);
    }

    @Test
    void callbackBoundToBrowserAndConsumedExactlyOnce() throws Exception {
        platform();
        var pre = start();
        String path = callback(pre, "platform");
        for (String bad : new String[]{path + "&state=again", path.replace("state=", "state=x"), path + "&error=denied"}) {
            assertThat(bff("GET", bad, pre, null, null).statusCode()).isEqualTo(400);
        }
        assertThat(bff("GET", path, start(), null, null).statusCode()).isEqualTo(400);
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            var a = pool.submit(() -> bff("GET", path, pre, null, null).statusCode());
            var b = pool.submit(() -> bff("GET", path, pre, null, null).statusCode());
            assertThat(java.util.List.of(a.get(), b.get())).containsExactlyInAnyOrder(302, 400);
        }
        assertThat(bff("GET", path, pre, null, null).statusCode()).isEqualTo(400);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?", Integer.class, account)).isOne();
    }

    @Test
    void rejectsNonceMismatchWithoutSettingCookie() throws Exception {
        platform();
        var pre = start();
        var path = callback(pre, "platform");
        var pending = (com.fasterxml.jackson.databind.node.ObjectNode) json.readTree(redis.opsForValue().get(pre.key()).substring(6));
        pending.put("nonce", "different");
        redis.opsForValue().set(pre.key(), "login:" + pending, java.time.Duration.ofMinutes(1));
        var denied = bff("GET", path, pre, null, null);
        assertThat(denied.statusCode()).as(denied.body()).isEqualTo(401);
        assertThat(denied.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(redis.hasKey(pre.key())).isFalse();
    }

    @Test
    void deniedAuthorizationConsumesStateAndDoesNotEchoError() throws Exception {
        var pre = start();
        var state = query(begin(pre, "tenant")).get("state");
        var denied = bff("GET", "callback?error=refused&state=" + state, pre, null, null);
        assertThat(denied.statusCode()).isEqualTo(403);
        assertThat(denied.body()).doesNotContain("refused", state);
        assertThat(redis.hasKey(pre.key())).isFalse();
    }

    private static final String TENANTS = "api/admin/tenants";

    @Test
    void localRejectionsAreAuditedWithoutBrowserInput() throws Exception {
        platform();
        var pre = start();
        var path = callback(pre, "platform");
        var accepted = bff("GET", path, pre, null, null);
        assertThat(accepted.statusCode()).isEqualTo(302);
        assertLocalRejection(bff("GET", path, pre, null, null), 400, "BFF_CALLBACK");
        var missingCsrf = new Browser(adminCookie(accepted), null);
        assertLocalRejection(bff("POST", TENANTS, missingCsrf, SITE, "{}"), 403, "BFF_PROXY_WRITE");
        assertLocalRejection(bff("POST", "logout", missingCsrf, SITE, null), 403, "BFF_LOGOUT");
        assertLocalRejection(bff("POST", "logout-all", missingCsrf, SITE, null), 403, "BFF_LOGOUT_ALL");
        assertLocalRejection(bff("POST", "login", start(), "https://iam.test", "{}"), 403, "BFF_LOGIN");
        assertThat(activeSessions()).isOne();
    }

    private void assertLocalRejection(HttpResponse<String> response, int status, String action) throws Exception {
        assertThat(response.statusCode()).isEqualTo(status);
        var error = json.readTree(response.body());
        String requestId = error.path("request_id").asText();
        assertThat(requestId).isNotBlank();
        org.awaitility.Awaitility.await().atMost(Duration.ofSeconds(3)).untilAsserted(() ->
                assertThat(jdbc.queryForObject("""
                        SELECT count(*) FROM iam_audit_log WHERE request_id=? AND action=? AND result='FAILURE'
                        AND target='iam-admin-web' AND summary=? AND actor_id IS NULL AND tenant_id IS NULL
                        """, Integer.class, requestId, action, error.path("code").asText())).isOne());
    }

    @Test
    void ownClientIsReadOnlyAndBusinessClientsRemainManageable() throws Exception {
        platform();
        var browser = authenticated("platform");
        String path = "api/admin/clients/";
        String own = path + "iam-admin-web";
        String config = json.writeValueAsString(Map.of("redirect_uris", List.of("https://app.test/new")));
        String unchanged = "SELECT client_secret, redirect_uris FROM oauth2_registered_client WHERE client_id='iam-admin-web'";
        var before = jdbc.queryForMap(unchanged);
        for (var result : List.of(bff("PUT", own + "/configuration", browser, SITE, config),
                bff("POST", own + "/rotate-secret?source=test", browser, SITE, null))) {
            assertThat(result.statusCode()).isEqualTo(403);
            assertThat(result.body()).contains("FORBIDDEN_ADMIN_SCOPE").doesNotContain("client_secret");
            var requestId = json.readTree(result.body()).path("request_id").asText();
            org.awaitility.Awaitility.await().atMost(Duration.ofSeconds(3)).untilAsserted(() ->
                    assertThat(jdbc.queryForObject("""
                            SELECT count(*) FROM iam_audit_log WHERE request_id=? AND actor_id=? AND target='iam-admin-web'
                            AND action='BFF_PROXY_WRITE' AND result='FAILURE' AND summary='FORBIDDEN_ADMIN_SCOPE'
                            """, Integer.class, requestId, account)).isOne());
        }
        assertThat(before.equals(jdbc.queryForMap(unchanged))).isTrue();
        var list = bff("GET", "api/admin/clients?keyword=iam-admin-web", browser, null, null);
        assertThat(list.statusCode()).isEqualTo(200);
        assertThat(list.body()).contains("iam-admin-web").doesNotContain("client_secret");
        var business = path + web.getClientId();
        assertThat(bff("PUT", business + "/configuration", browser, SITE, config).statusCode()).isEqualTo(204);
        var rotated = bff("POST", business + "/rotate-secret", browser, SITE, null);
        assertThat(rotated.statusCode()).isEqualTo(200);
        assertThat(json.readTree(rotated.body()).path("client_secret").asText().length()).isEqualTo(43);
    }

    @Test
    void proxyChecksSessionAndCsrfBeforeWritingAndPreservesAdminAudit() throws Exception {
        platform();
        var browser = authenticated("platform");
        String code = "bff" + phone;
        String create = json.writeValueAsString(Map.of("tenant_code", " " + code.toUpperCase() + " ", "tenant_name", "测试租户"));
        assertThat(bff("GET", TENANTS, null, null, null).statusCode()).isEqualTo(401);
        assertThat(bff("GET", TENANTS, start(), null, null).statusCode()).isEqualTo(401);
        assertThat(bff("POST", TENANTS, browser, "https://iam.test", create).statusCode()).isEqualTo(403);
        assertThat(bff("POST", TENANTS, new Browser(browser.cookie(), null), SITE, create).statusCode()).isEqualTo(403);
        assertThat(bff("GET", "api/admin/tenant-code-availability?tenant_code=%20" + code + "%20", browser, null, null)
                .body()).contains("\"available\":true");
        var result = bff("POST", TENANTS, browser, SITE, create);
        assertThat(result.statusCode()).as(result.body()).isEqualTo(200);
        assertThat(result.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(result.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(result.body()).contains(code + "_admin", "initial_password").doesNotContain("access_token", "refresh_token");
        var tenant = json.readTree(result.body()).path("tenant").path("tenant_id").asText();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND tenant_id=? AND action='TENANT_CREATE' AND result='SUCCESS'
                """, Integer.class, account, java.util.UUID.fromString(tenant))).isOne();
        assertThat(bff("POST", TENANTS, browser, SITE, create).statusCode()).isEqualTo(409);
        assertThat(bff("PATCH", TENANTS + "/" + tenant, browser, SITE, "{\"tenant_name\":\"更名\"}").statusCode()).isEqualTo(204);
        var list = bff("GET", TENANTS + "?keyword=" + code, browser, null, null);
        assertThat(list.body()).contains("更名", code).doesNotContain("initial_password");
    }

    @Test
    void sessionViewRejectsLegacyPersonalAccountEvenWhenPlatformRoleRemains() throws Exception {
        platform();
        var browser = authenticated("platform");
        jdbc.update("UPDATE iam_account SET account_type='PERSONAL',phone=? WHERE account_id=?", phone, account);
        var response = bff("GET", "session", browser, null, null);
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(redis.hasKey(browser.key())).isFalse();
    }

    @Test
    void invitationProductsFollowOnlyTheCurrentTenantSubscription() throws Exception {
        var tenant = tenantAdmin();
        var browser = authenticated("tenant");
        String path = "invitation-products";
        var result = bff("GET", path, browser, null, null);
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(result.headers().firstValue("Cache-Control")).contains("no-store");
        var products = json.readTree(result.body());
        assertThat(products.size()).isOne();
        assertThat(products.get(0).path("product_id").asText()).isEqualTo(product.toString());
        assertThat(bff("GET", path + "?tenant_id=" + tenant, browser, null, null).statusCode()).isEqualTo(400);
        assertThat(bff("POST", path, browser, SITE, "{}").statusCode()).isBetween(400, 499);
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", tenant);
        assertThat(bff("GET", path, browser, null, null).body()).isEqualTo("[]");
    }

    @Test
    void tenantCannotCreateAnEmployeeThroughTheOldProxyRoute() throws Exception {
        var tenant = tenantAdmin();
        var browser = authenticated("tenant");
        var response = bff("POST", TENANTS + "/" + tenant + "/members", browser, SITE,
                "{\"phone\":\"13511223344\"}");
        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(response.body()).doesNotContain("initial_password");
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone='13511223344'")).isEmpty();
    }

    @Test
    void proxyRetainsLiveMembershipAndRouteChecks() throws Exception {
        var tenant = tenantAdmin();
        var browser = authenticated("tenant");
        var members = TENANTS + "/" + tenant + "/members";
        for (String path : new String[]{TENANTS, TENANTS + "/" + java.util.UUID.randomUUID() + "/members"}) {
            var denied = bff("GET", path, browser, null, null);
            assertThat(denied.statusCode()).as(denied.body()).isEqualTo(403);
            assertThat(denied.body()).contains("FORBIDDEN_ADMIN_SCOPE");
        }
        assertThat(bff("GET", members, browser, null, null).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='BFF_PROXY_READ'
                """, Integer.class, account)).isZero();
        jdbc.update("UPDATE iam_account_tenant SET membership_version=membership_version+1 WHERE account_id=?", account);
        var stale = bff("GET", members, browser, null, null);
        assertThat(stale.statusCode()).isEqualTo(401);
        assertThat(stale.body()).contains("MEMBERSHIP_VERSION_MISMATCH");
        assertThat(stale.headers().firstValue("Set-Cookie").orElseThrow()).contains("Max-Age=0");
        assertThat(redis.hasKey(browser.key())).isFalse();
        assertThat(consumed()).isZero();
    }

    @Test
    void proxyRefusesCallerCredentialsAndNonAdminTargets() throws Exception {
        platform();
        var browser = authenticated("platform");
        assertThat(bff("GET", "invitation-products", browser, null, null).statusCode()).isEqualTo(403);
        var mixed = HttpRequest.newBuilder(URI.create("http://localhost:" + port + PREFIX + TENANTS))
                .header("Cookie", NAME + "=" + browser.cookie()).header("Authorization", "Bearer caller").GET().build();
        assertThat(http.send(mixed, HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(403);
        assertThat(bff("GET", "api/auth/portal-context", browser, null, null).statusCode()).isBetween(400, 499);
        assertThat(bff("GET", "api/admin/%74enants", browser, null, null).statusCode()).isBetween(400, 499);
    }

    @Autowired Environment environment;

    private int consumed() {
        return jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                WHERE s.account_id=? AND r.consumed_at IS NOT NULL
                """, Integer.class, account);
    }

    @Test
    void firstRequestAfterSigningKeyRetirementRefreshesBeforeProxyOrLogout() throws Exception {
        platform();
        var proxy = authenticated("platform");
        var single = authenticated("platform");
        var all = authenticated("platform");
        var rotated = bff("POST", "api/admin/keys/rotate", proxy, SITE, null);
        assertThat(rotated.statusCode()).as(rotated.body()).isEqualTo(200);
        var start = clock.instant();
        try {
            clock.advance(Duration.ofMinutes(31));
            // 三个浏览器都没有先查询 session，旧 AT 的 kid 已退出验签窗口。
            assertThat(bff("GET", TENANTS, proxy, null, null).statusCode()).isEqualTo(200);
            assertThat(consumed()).isOne();
            var logout = bff("POST", "logout", single, SITE, null);
            assertThat(logout.statusCode()).isEqualTo(200);
            assertThat(json.readTree(logout.body()).path("redirect").asText()).isEqualTo("https://iam.test/logout");
            assertThat(activeSessions()).isEqualTo(2);
            assertThat(consumed()).isEqualTo(2);
            assertThat(bff("POST", "logout-all", all, SITE, null).statusCode()).isEqualTo(204);
            assertThat(consumed()).isEqualTo(3);
            assertThat(activeSessions()).isZero();
            assertThat(liveSso()).isZero();
        } finally {
            clock.advance(Duration.between(clock.instant(), start));
        }
    }

    @Test
    void temporaryGuardsDoNotDestroyTheAdminSession() throws Exception {
        var tenant = tenantAdmin();
        var browser = authenticated("tenant");
        for (var key : List.of("iam:account:ver:" + account, "iam:tenant:" + tenant,
                stateKey(jdbc, account, tenant))) {
            var operation = java.util.UUID.randomUUID();
            jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, operation);
            try {
                var blocked = bff("GET", "session", browser, null, null);
                assertThat(blocked.statusCode()).isEqualTo(503);
                assertThat(blocked.body()).contains("AUTH_STATE_UNAVAILABLE");
                assertThat(blocked.headers().allValues("Set-Cookie")).isEmpty();
                assertThat(redis.hasKey(browser.key())).isTrue();
            } finally {
                jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=? AND operation_id=?", key, operation);
            }
            var recovered = bff("GET", "session", browser, null, null);
            assertThat(recovered.statusCode()).isEqualTo(200);
            assertThat(recovered.body()).contains(tenant.toString(), "TENANT_ADMIN");
        }
        assertThat(consumed()).isZero();
    }

    @Test
    void twoServersShareOneRotationAndCommitTheWriteOnce() throws Exception {
        platform();
        var browser = authenticated("platform");
        var start = clock.instant();
        var properties = new HashMap<String, Object>();
        for (String key : List.of("spring.datasource.url", "spring.datasource.username", "spring.datasource.password",
                "spring.data.redis.host", "spring.data.redis.port", "spring.data.redis.database", "spring.data.redis.username", "spring.data.redis.password",
                "IAM_JWK_KEK", "iam.issuer", "IAM_ADMIN_BFF_CLIENT_SECRET", "IAM_ADMIN_BFF_REDIRECT_URI")) {
            properties.put(key, environment.getRequiredProperty(key));
        }
        properties.put("server.port", 0);
        properties.put("server.address", "127.0.0.1");
        try (var peer = new SpringApplicationBuilder(IamApplication.class, Time.class)
                .initializers(ctx -> ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("peer", properties))).run();
             var pool = java.util.concurrent.Executors.newFixedThreadPool(10)) {
            int other = ((ServletWebServerApplicationContext) peer).getWebServer().getPort();
            var peerClock = peer.getBean(AdjustableClock.class);
            clock.advance(Duration.ofMinutes(31));
            peerClock.advance(Duration.between(peerClock.instant(), clock.instant()));
            String create = json.writeValueAsString(Map.of("tenant_code", "once" + phone, "tenant_name", "单次"));
            var gate = new java.util.concurrent.CyclicBarrier(10);
            var results = new java.util.ArrayList<java.util.concurrent.Future<HttpResponse<String>>>();
            for (int i = 0; i < 10; i++) {
                int index = i;
                results.add(pool.submit(() -> {
                    gate.await(10, java.util.concurrent.TimeUnit.SECONDS);
                    if (index == 0) return bff("POST", TENANTS, browser, SITE, create);
                    return bffAt(index % 2 == 0 ? port : other, "GET", index % 3 == 0 ? "session" : TENANTS, browser, null, null);
                }));
            }
            for (var future : results) {
                var result = future.get();
                assertThat(result.statusCode()).as(result.body()).isEqualTo(200);
            }
            assertThat(consumed()).isOne();
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                    WHERE s.account_id=? AND r.consumed_at IS NULL AND r.revoked_at IS NULL AND s.status='ACTIVE'
                    """, Integer.class, account)).isOne();
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='TENANT_CREATE' AND result='SUCCESS'",
                    Integer.class, account)).isOne();
            assertThat(redis.opsForValue().get(browser.key())).startsWith("session:");
        } finally {
            clock.advance(Duration.between(clock.instant(), start));
        }
    }

    @Test
    void tenantRefreshKeepsScopeAndDoesNotRetryAfterRevocation() throws Exception {
        var tenant = tenantAdmin();
        var browser = authenticated("tenant");
        var start = clock.instant();
        var path = TENANTS + "/" + tenant + "/members";
        try {
            clock.advance(Duration.ofMinutes(31));
            var result = bff("GET", path, browser, null, null);
            assertThat(result.statusCode()).as(result.body()).isEqualTo(200);
            assertThat(consumed()).isOne();
            assertThat(bff("GET", "session", browser, null, null).body()).contains(tenant.toString(), "TENANT_ADMIN");
            jdbc.update("UPDATE iam_account_tenant SET membership_version=membership_version+1 WHERE account_id=?", account);
            clock.advance(Duration.ofMinutes(31));
            var rejected = bff("GET", path, browser, null, null);
            assertThat(rejected.statusCode()).as(rejected.body()).isEqualTo(401);
            assertThat(redis.hasKey(browser.key())).isFalse();
            assertThat(bff("GET", path, browser, null, null).statusCode()).isEqualTo(401);
            assertThat(consumed()).isOne();
        } finally {
            clock.advance(Duration.between(clock.instant(), start));
        }
    }

    private int liveSso() {
        return jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL",
                Integer.class, account);
    }

    private int activeSessions() {
        return jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND status='ACTIVE'",
                Integer.class, account);
    }

    @ParameterizedTest @ValueSource(strings = {"logout", "logout-all"})
    void invalidLogoutLeavesSessionsUnchanged(String path) throws Exception {
        platform();
        var browser = authenticated("platform");
        assertThat(bff("POST", path, browser, "https://iam.test", null).statusCode()).isEqualTo(403);
        assertThat(bff("POST", path, new Browser(browser.cookie(), null), SITE, null).statusCode()).isEqualTo(403);
        assertThat(bff("POST", path + "?redirect=other", browser, SITE, null).statusCode()).isEqualTo(400);
        assertThat(bff("GET", path, browser, null, null).statusCode()).isBetween(400, 499);
        assertThat(redis.hasKey(browser.key())).isTrue();
        assertThat(activeSessions()).isOne();
        assertThat(liveSso()).isOne();
    }

    @Test
    void logoutRefreshesExpiredAtAndLeavesPortalForTopLevelNavigation() throws Exception {
        platform();
        var first = authenticated("platform");
        var second = authenticated("platform");
        var start = clock.instant();
        try {
            clock.advance(Duration.ofMinutes(31));
            var result = bff("POST", "logout", first, SITE, null);
            assertThat(result.statusCode()).as(result.body()).isEqualTo(200);
            assertThat(json.readTree(result.body())).isEqualTo(json.valueToTree(Map.of("redirect", "https://iam.test/logout")));
            assertThat(adminCookie(result)).isEmpty();
            assertThat(result.headers().firstValue("Set-Cookie").orElseThrow()).contains("Max-Age=0");
            assertThat(redis.hasKey(first.key())).isFalse();
            assertThat(redis.hasKey(second.key())).isTrue();
            assertThat(activeSessions()).isOne();
            assertThat(consumed()).isOne();
            assertThat(liveSso()).isEqualTo(2);
            assertThat(bff("GET", TENANTS, first, null, null).statusCode()).isEqualTo(401);
            assertThat(bff("GET", TENANTS, second, null, null).statusCode()).isEqualTo(200);
        } finally {
            clock.advance(Duration.between(clock.instant(), start));
        }
    }

    @Test
    void logoutAllRevokesOtherBrowsersAndSsoAndIncrementsVersionOnce() throws Exception {
        platform();
        var first = authenticated("platform");
        var second = authenticated("platform");
        var result = bff("POST", "logout-all", first, SITE, null);
        assertThat(result.statusCode()).as(result.body()).isEqualTo(204);
        assertThat(result.body()).isEmpty();
        assertThat(adminCookie(result)).isEmpty();
        assertThat(redis.hasKey(first.key())).isFalse();
        assertThat(activeSessions()).isZero();
        assertThat(liveSso()).isZero();
        assertThat(bff("GET", "session", second, null, null).statusCode()).isEqualTo(401);
        assertThat(redis.hasKey(second.key())).isFalse();
        assertThat(bff("POST", "logout-all", first, SITE, null).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account)).isEqualTo(2L);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                WHERE s.account_id=? AND r.revoked_at IS NULL
                """, Integer.class, account)).isZero();
    }

    @ParameterizedTest @ValueSource(strings = {"platform", "tenant"})
    void validatesGrantAndEntryAgainstActualSasResponses(String entry,
            @Autowired org.springframework.context.ApplicationContext context) throws Exception {
        if ("platform".equals(entry)) platform();
        else tenantAdmin();
        var pre = start();
        var path = callback(pre, entry);
        var pending = json.readTree(redis.opsForValue().get(pre.key()).substring(6));
        var code = query(URI.create(path)).get("code");
        var exchange = token(Map.of("grant_type", "authorization_code", "code", code,
                "redirect_uri", pending.get("redirect").textValue(), "code_verifier", pending.get("verifier").textValue()),
                "iam-admin-web", IAM_ADMIN_BFF_CLIENT_SECRET);
        assertThat(exchange.statusCode()).isEqualTo(200);
        com.iam.admin.bff.AdminBffResponseChecks.verify(context, entry, pending.get("nonce").textValue(),
                (com.fasterxml.jackson.databind.node.ObjectNode) json.readTree(exchange.body()), refresh -> {
                    var response = token(Map.of("grant_type", "refresh_token", "refresh_token", refresh),
                            "iam-admin-web", IAM_ADMIN_BFF_CLIENT_SECRET);
                    assertThat(response.statusCode()).isEqualTo(200);
                    return (com.fasterxml.jackson.databind.node.ObjectNode) json.readTree(response.body());
                });
        assertThat(consumed()).isOne();
    }
    @Test
    void tenantRosterViaSameOriginProxy() throws Exception {
        var tenant = tenantAdmin();
        var browser = authenticated("tenant");
        var path = TENANTS + "/" + tenant + "/subscribed-products";
        var roster = path + "/" + product + "/admins";
        var member = jdbc.queryForObject("""
                WITH person AS (INSERT INTO iam_account(phone,display_name,account_type)
                    VALUES (?,'受邀成员','PERSONAL') RETURNING account_id)
                INSERT INTO iam_account_tenant(account_id,tenant_id) SELECT account_id,? FROM person RETURNING id
                """, java.util.UUID.class, phone, tenant);
        var body = json.writeValueAsString(Map.of("roster_version", 1, "membership_ids", List.of(member)));
        assertThat(bff("GET", roster, browser, null, null).body()).contains("\"items\":[]");
        assertThat(bff("PUT", roster, browser, null, body).statusCode()).isEqualTo(403);
        assertThat(bff("PUT", roster, new Browser(browser.cookie(), null), SITE, body).statusCode()).isEqualTo(403);
        var saved = bff("PUT", roster, browser, SITE, body);
        assertThat(saved.statusCode()).as(saved.body()).isEqualTo(200);
        assertThat(bff("GET", roster, browser, null, null).body()).isEqualTo(saved.body()).contains(member.toString());
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?",
                java.sql.Timestamp.from(clock.instant()), tenant);
        assertThat(bff("GET", path, browser, null, null).body()).isEqualTo("{\"items\":[]}");
        assertThat(bff("PUT", roster, browser, SITE, body).statusCode()).isEqualTo(403);
    }

    @Test
    void tenantWorkspaceRequiresBothCookiesAndLiveBff() throws Exception {
        var tenant = tenantAdmin();
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        jdbc.update("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','总部')",tenant);
        var browser = authenticated("tenant");
        var response = bff("GET","session",browser,null,null);
        String work = response.headers().firstValue("Set-Cookie").orElseThrow().split(";",2)[0];
        assertThat(work).startsWith("__Host-iam-workspace=");
        String cookies = NAME+"="+browser.cookie()+"; "+work;
        String url = "http://localhost:"+port+"/api/v2/";
        var current = HttpRequest.newBuilder(URI.create(url+"workspace")).header("Cookie",cookies).GET().build();
        var state = http.send(current,HttpResponse.BodyHandlers.ofString());
        assertThat(state.statusCode()).as(state.body()).isEqualTo(200);
        assertThat(state.body()).contains("TENANT_ADMIN","role.holders","role.create").doesNotContain("role_id");
        var api = url+"tenants/"+tenant+"/";
        for (String path : List.of("products","members","nodes","roles",
                "products/"+product+"/permissions","products/"+product+"/templates")) {
            var request = HttpRequest.newBuilder(URI.create(api+path)).header("Cookie",cookies)
                    .header("X-Context-Version","1").GET().build();
            var result = http.send(request,HttpResponse.BodyHandlers.ofString());
            assertThat(result.statusCode()).as(path+result.body()).isEqualTo(200);
            assertThat(result.headers().firstValue("X-Policy-Revision")).contains("1");
            if (path.equals("products")) {
                assertThat(result.body()).contains(product.toString(), "IAM_MANAGEMENT", "BUSINESS_PRODUCT");
            } else if (path.startsWith("products/")) {
                assertThat(result.body()).contains("\"items\":[]", "\"catalog_version\":1");
            }
        }
        var create = HttpRequest.newBuilder(URI.create(api+"nodes")).header("Cookie",cookies)
                .header("X-Context-Version","1").header("Idempotency-Key",java.util.UUID.randomUUID().toString())
                .header("Content-Type","application/json").header("Origin",SITE)
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(Map.of("kind","REGION","name","西区",
                        "parent_id",jdbc.queryForObject("SELECT id FROM iam_org_node WHERE tenant_id=?",String.class,tenant)))));
        assertThat(http.send(create.build(),HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(403);
        var created = http.send(create.header(CSRF,browser.csrf()).build(),HttpResponse.BodyHandlers.ofString());
        assertThat(created.statusCode()).as(created.body()).isEqualTo(200);
        redis.delete(browser.key());
        assertThat(http.send(current,HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(401);
    }
}
