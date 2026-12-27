package com.iam.token;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.client.ClientIds;
import com.iam.common.SessionDigest;
import com.iam.infrastructure.AuthStateCache;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static com.iam.support.Memberships.current;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;

@TestPropertySource(properties = "iam.issuer=https://iam.test")
class LogoutIT extends SessionFixture {
    @LocalServerPort int port;
    @Autowired ObjectMapper json;
    @MockitoSpyBean AuthStateCache cache;
    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> post(String path, String... headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/" + path));
        if (headers.length != 0) {
            request.headers(headers);
        }
        return http.send(request.POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
    }

    private String sso() {
        String value = UUID.randomUUID().toString() + UUID.randomUUID();
        jdbc.update("""
                INSERT INTO iam_sso_session(session_hash,account_id,account_token_version,created_at,last_seen_at,
                    idle_expires_at,absolute_expires_at) VALUES (?,?,2,?,?,?,?)
                """, SessionDigest.hash(value), account, Timestamp.from(clock.instant()), Timestamp.from(clock.instant()),
                Timestamp.from(clock.instant().plus(Duration.ofHours(8))), Timestamp.from(clock.instant().plus(Duration.ofDays(1))));
        return value;
    }

    private String[] cookie(String value) {
        return new String[]{"Cookie", "__Host-iam=" + value, "Origin", "https://iam.test",
                "X-CSRF-Token", SessionDigest.hash("iam:portal:csrf:" + value)};
    }

    private boolean revoked(String value) {
        return jdbc.queryForObject("SELECT revoked_at IS NOT NULL FROM iam_sso_session WHERE session_hash=?",
                Boolean.class, SessionDigest.hash(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout-all"})
    void unauthenticatedLogoutUsesUtf8JsonWithMixedAccept(String path) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/" + path))
                .header("Accept", "application/json;charset=UTF-16LE, application/json;q=0.9")
                .POST(HttpRequest.BodyPublishers.noBody()).build();
        var response = http.send(request, HttpResponse.BodyHandlers.ofByteArray());
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().firstValue("Content-Type")).contains("application/json");
        var error = json.readTree(new String(response.body(), StandardCharsets.UTF_8));
        assertThat(error.path("code").asText()).isEqualTo("INVALID_CREDENTIALS");
        assertThat(error.path("request_id").asText()).isNotBlank();
    }

    @ParameterizedTest
    @ValueSource(strings = {"WEB","WECHAT_MINI","platform","tenant"})
    void bearerRevokesOnlySelectedFamily(String kind) throws Exception {
        var tokens = create(kind);
        var other = store.create(input("WECHAT_MINI", UUID.randomUUID()), jwt -> {});
        String current = sso();
        String bearer = "Bearer " + tokens.accessToken().getTokenValue();
        var response = post("logout", "Authorization", bearer);
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("REVOKED");
        assertThat(jdbc.queryForObject("SELECT revoked_at IS NOT NULL FROM iam_refresh_token WHERE session_id=?",
                Boolean.class, sid)).isTrue();
        assertThat(revoked(current)).isFalse();
        assertThat(post("logout", "Authorization", bearer).statusCode()).isEqualTo(401);
        store.refreshMini(other.refreshToken().getTokenValue(), mini);
    }

    @Test
    void portalRequiresMatchingOriginAndSessionCsrfAndOnlyClearsCurrentCookie() throws Exception {
        var tokens = create("WECHAT_MINI");
        String current = sso();
        String other = sso();
        assertThat(post("logout").statusCode()).isEqualTo(401);
        assertThat(post("logout", "Cookie", "__Host-iam=" + current).statusCode()).isEqualTo(403);
        String[] crossSite = cookie(current);
        crossSite[3] = "https://other.test";
        assertThat(post("logout", crossSite).statusCode()).isEqualTo(403);
        String[] wrong = cookie(current);
        wrong[5] = cookie(other)[5];
        assertThat(post("logout", wrong).statusCode()).isEqualTo(403);
        assertThat(revoked(current)).isFalse();
        var response = post("logout", cookie(current));
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.headers().firstValue("Set-Cookie").orElseThrow())
                .contains("__Host-iam=;", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=0", "Path=/")
                .doesNotContain("Domain", current);
        assertThat(revoked(current)).isTrue();
        assertThat(revoked(other)).isFalse();
        assertThat(post("logout", cookie(current)).statusCode()).isEqualTo(401);
        store.refreshMini(tokens.refreshToken().getTokenValue(), mini);
    }

    @Test
    void expiredOrMismatchedAccessDoesNotRevoke() throws Exception {
        var token = create("WEB").accessToken().getTokenValue();
        assertThat(post("logout", "Authorization", "Bearer bad").statusCode()).isEqualTo(401);
        jdbc.update("UPDATE iam_account_tenant SET membership_version=6 WHERE tenant_id=?", tenant);
        assertThat(post("logout", "Authorization", "Bearer " + token).statusCode()).isEqualTo(401);
        clock.advance(Duration.ofMinutes(30));
        assertThat(post("logout", "Authorization", "Bearer " + token).body()).contains("TOKEN_EXPIRED");
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("ACTIVE");
    }

    @Test
    void redisFailureLeavesCommittedRevocationAndOutbox() throws Exception {
        var tokens = create("WECHAT_MINI");
        doThrow(new RedisConnectionFailureException("offline")).when(cache).publishSession(eq(sid), any());
        var response = post("logout", "Authorization", "Bearer " + tokens.accessToken().getTokenValue());
        assertThat(response.statusCode()).isEqualTo(204);
        assertThatThrownBy(() -> store.refreshMini(tokens.refreshToken().getTokenValue(), mini))
                .hasMessage("SESSION_REVOKED");
        assertThat(jdbc.queryForObject("SELECT retry_count FROM iam_auth_state_outbox WHERE state_key=?",
                Integer.class, "iam:session:state:" + sid)).isEqualTo(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"cookie", "bearer"})
    void globalLogoutRevokesAllProductsTenantsAndSso(String entry) throws Exception {
        var original = create("WEB");
        String first = sso();
        String second = sso();
        UUID nextSid = UUID.randomUUID();
        var other = store.create(input("WECHAT_MINI", nextSid), jwt -> {});
        // 另一租户及产品使用独立客户端和授权快照。
        UUID elsewhere = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?, 'second') RETURNING tenant_id
                """, UUID.class, "t" + UUID.randomUUID().toString().substring(0, 8));
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", account, elsewhere);
        String code = "P" + tenant.toString().substring(0, 8).toUpperCase(Locale.ROOT);
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES (?, 'another') RETURNING id
                """, UUID.class, code);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,?)",
                elsewhere, product, Timestamp.from(clock.instant().minusSeconds(1)));
        var client = RegisteredClient.from(web)
                .id(UUID.randomUUID().toString()).clientId(ClientIds.newBusinessClientId())
                .clientSecret(UUID.randomUUID().toString()).build();
        new JdbcRegisteredClientRepository(jdbc).save(client);
        jdbc.update("INSERT INTO iam_client_metadata(registered_client_id,client_type,product_id) VALUES (?,'WEB',?)",
                client.getId(), product);
        UUID lastSid = UUID.randomUUID();
        var last = store.create(new RefreshTokenStore.NewSession(lastSid, account, 2, elsewhere,
                current(jdbc, account, elsewhere), code, client,
                "WEB", client.getScopes(), null), jwt -> {});
        String[] credential = entry.equals("cookie") ? cookie(first)
                : new String[]{"Authorization", "Bearer " + original.accessToken().getTokenValue()};
        var response = post("logout-all", credential);
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.body()).isEmpty();
        if (entry.equals("cookie")) {
            assertThat(response.headers().firstValue("Set-Cookie").orElseThrow()).contains("Max-Age=0");
        }
        assertThat(revoked(first)).isTrue();
        assertThat(revoked(second)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT account_token_version FROM iam_account WHERE account_id=? AND status='ACTIVE'
                """, Long.class, account)).isEqualTo(3);
        assertThat(redis.opsForValue().get("iam:account:ver:" + account)).contains("ACTIVE", "3");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session s JOIN iam_refresh_token r USING(session_id)
                WHERE s.account_id=? AND s.status='REVOKED' AND r.revoked_at IS NOT NULL
                """, Integer.class, account)).isEqualTo(3);
        for (var tokens : List.of(original, other, last)) {
            assertThat(post("logout", "Authorization", "Bearer " + tokens.accessToken().getTokenValue()).statusCode())
                    .isEqualTo(401);
        }
        assertThatThrownBy(() -> store.refreshMini(other.refreshToken().getTokenValue(), mini)).hasMessage("SESSION_REVOKED");
        assertThatThrownBy(() -> store.rotate(last.refreshToken().getTokenValue(), client, "WEB")).hasMessage("SESSION_REVOKED");
        assertThat(post("logout-all", cookie(second)).statusCode()).isEqualTo(401);
        for (var session : List.of(sid, nextSid, lastSid)) {
            String key = "iam:session:state:" + session;
            outbox.retry(key);
            assertThat(redis.opsForValue().get(key)).contains("REVOKED");
        }
    }

    @Test
    void concurrentRefreshAndOldAuthenticatedContextDeniedWhileAccountBlocked() throws Exception {
        var issued = create("WECHAT_MINI");
        var blocked = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        String key = "iam:account:ver:" + account;
        doAnswer(call -> {
            var result = call.callRealMethod();
            blocked.countDown();
            assertThat(resume.await(10, TimeUnit.SECONDS)).isTrue();
            return result;
        }).when(cache).block(eq(key), any());
        try (var executor = Executors.newSingleThreadExecutor()) {
            var logout = executor.submit(() -> post("logout-all", "Authorization", "Bearer " + issued.accessToken().getTokenValue()));
            try {
                assertThat(blocked.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(redis.opsForValue().get(key)).contains("BLOCKED");
                assertThatThrownBy(() -> store.refreshMini(issued.refreshToken().getTokenValue(), mini))
                        .hasMessage("SESSION_REVOKED");
                assertThatThrownBy(() -> store.create(input("WEB", UUID.randomUUID()), jwt -> {}))
                        .isInstanceOf(OAuth2AuthenticationException.class);
            } finally {
                resume.countDown();
            }
            assertThat(logout.get().statusCode()).isEqualTo(204);
        }
        assertThatThrownBy(() -> store.create(input("WEB", UUID.randomUUID()), jwt -> {}))
                .isInstanceOf(OAuth2AuthenticationException.class);
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("REVOKED");
    }

    @Test
    void revokedSsoAtRecheckRestoresGuardWithoutBumpingVersion() throws Exception {
        create("WEB");
        String value = sso();
        String key = "iam:account:ver:" + account;
        doAnswer(call -> {
            var result = call.callRealMethod();
            jdbc.update("UPDATE iam_sso_session SET revoked_at=now() WHERE account_id=?", account);
            return result;
        }).when(cache).block(eq(key), any());
        assertThat(post("logout-all", cookie(value)).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account)).isEqualTo(2);
        assertThat(jdbc.queryForList("SELECT * FROM iam_auth_state_guard WHERE state_key=?", key)).isEmpty();
        assertThat(redis.opsForValue().get(key)).contains("ACTIVE");
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("ACTIVE");
    }

    @Test
    void globalLogoutRequiresProtectionAndRetriesPublicationAfterCommit() throws Exception {
        var issued = create("WEB");
        String key = "iam:account:ver:" + account;
        doThrow(new RedisConnectionFailureException("offline")).doCallRealMethod()
                .when(cache).release(eq(key), any(), any());
        var response = post("logout-all", "Authorization", "Bearer " + issued.accessToken().getTokenValue());
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(redis.opsForValue().get(key)).contains("BLOCKED");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account)).isEqualTo(3);
        outbox.retry(key);
        assertThat(redis.opsForValue().get(key)).contains("ACTIVE", "3");
    }

    @Test
    void bearerWithCurrentCookieChecksCsrfAndClearsBrowser() throws Exception {
        String authorization = "Bearer " + create("WEB").accessToken().getTokenValue();
        String current = sso();
        var headers = cookie(current);
        assertThat(post("logout-all", "Authorization", authorization, "Cookie", headers[1]).statusCode()).isEqualTo(403);
        assertThat(revoked(current)).isFalse();
        var response = post("logout-all", "Authorization", authorization, "Cookie", headers[1],
                "Origin", headers[3], "X-CSRF-Token", headers[5]);
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.headers().firstValue("Set-Cookie").orElseThrow()).contains("Max-Age=0");
        assertThat(revoked(current)).isTrue();
    }

    @Test
    void failedProtectionStopsBeforeVersionChange() throws Exception {
        var issued = create("WEB");
        String key = "iam:account:ver:" + account;
        doThrow(new RedisConnectionFailureException("offline")).when(cache).block(eq(key), any());
        var response = post("logout-all", "Authorization", "Bearer " + issued.accessToken().getTokenValue());
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                Integer.class, key)).isEqualTo(1);
        assertThatThrownBy(() -> store.rotate(issued.refreshToken().getTokenValue(), web, "WEB"))
                .hasMessage("SESSION_REVOKED");
    }
}
