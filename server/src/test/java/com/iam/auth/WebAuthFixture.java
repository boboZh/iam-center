package com.iam.auth;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.client.ClientIds;
import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import com.iam.token.RefreshTokenStore;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.context.TestPropertySource;

import static com.iam.support.Memberships.current;

@Import(WebAuthFixture.Time.class)
@TestPropertySource(properties = {"iam.issuer=https://iam.test", "iam.login.ip-failures=6"})
abstract class WebAuthFixture extends ContainerIntegrationTest {
    @TestConfiguration
    static class Time {
        @Bean @Primary AdjustableClock adjustableClock(Clock clock) {
            return new AdjustableClock(clock.instant().truncatedTo(ChronoUnit.SECONDS));
        }
    }
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;
    @Autowired AccountPasswordEncoder passwords;
    @Autowired PortalFlowStore flows;
    @Autowired PortalSession portal;
    @Autowired AdjustableClock clock;
    @LocalServerPort int port;
    final HttpClient http = HttpClient.newHttpClient();
    static final AtomicLong PHONES = new AtomicLong(13700000000L);
    final UUID account = UUID.randomUUID();
    final String phone = Long.toString(PHONES.incrementAndGet());
    final String password = AccountPasswordPolicy.PERSONAL.generate();
    final String clientSecret = UUID.randomUUID().toString();
    RegisteredClient web;
    UUID product;

    @BeforeEach
    void fixture() {
        jdbc.update("INSERT INTO iam_account(account_id,phone,password_hash,display_name,account_type) VALUES (?,?,?,'tester','PERSONAL')",
                account, phone, passwords.encode(AccountPasswordPolicy.PERSONAL, password));
        product = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES (?,'test') RETURNING id", UUID.class,
                "P" + UUID.randomUUID().toString().replace("-", "").substring(0, 16).toUpperCase());
        web = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(ClientIds.newBusinessClientId())
                .clientSecret(PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(clientSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("https://app.test/callback").scope("openid")
                .clientSettings(ClientSettings.builder().requireProofKey(true).build()).build();
        new JdbcRegisteredClientRepository(jdbc).save(web);
        jdbc.update("INSERT INTO iam_client_metadata(registered_client_id,client_type,product_id) VALUES (?,'WEB',?)", web.getId(), product);
        // 仅清本测试用到的来源窗口，避免不同测试共用 HTTP loopback IP 影响断言。
        redis().keys("iam:limit:login:ip:*").forEach(redis()::delete);
    }

    @Autowired org.springframework.data.redis.core.StringRedisTemplate redis;
    org.springframework.data.redis.core.StringRedisTemplate redis() { return redis; }

    final String username = "admin_" + phone;

    void platformAccount(String role) {
        jdbc.update("""
                UPDATE iam_account SET phone=NULL,username=?,account_type='PLATFORM',platform_role=?
                WHERE account_id=?
                """, username, role, account);
    }

    UUID tenantAdmin() {
        jdbc.update("UPDATE iam_account SET phone=NULL,username=?,account_type='TENANT_ADMIN' WHERE account_id=?",
                username, account);
        return tenant("TENANT_ADMIN", 0);
    }

    UUID tenant(String role, int joinedOrder) {
        UUID tenant = subscribedTenant();
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role,joined_at) VALUES (?,?,?,?)", account, tenant,
                role, Timestamp.from(clock.instant().plusSeconds(joinedOrder)));
        return tenant;
    }

    void insertPreference(UUID productId, UUID tenant) {
        jdbc.update("""
                INSERT INTO iam_recent_tenant(account_id,product_id,tenant_id,membership_id) VALUES (?,?,?,?)
                """, account, productId, tenant, current(jdbc, account, tenant).id());
    }

    UUID subscribedTenant() {
        UUID tenant = jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?,'tenant') RETURNING tenant_id",
                UUID.class, "t" + UUID.randomUUID().toString().replace("-", "").substring(0, 15));
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,?)", tenant, product,
                Timestamp.from(clock.instant().minusSeconds(30)));
        return tenant;
    }

    @Autowired RefreshTokenStore sessions;

    RefreshTokenStore.Tokens businessSession(UUID tenant) {
        String audience = jdbc.queryForObject("SELECT product_code FROM iam_product WHERE id=?", String.class, product);
        return sessions.create(new RefreshTokenStore.NewSession(UUID.randomUUID(), account, 1, tenant,
                current(jdbc, account, tenant), audience,
                web, "WEB", Set.of("openid"), "test"), jwt -> {});
    }

    String adminToken(UUID tenant) {
        return adminToken(account, tenant);
    }

    String independentPlatformToken() {
        UUID operator = jdbc.queryForObject("""
                INSERT INTO iam_account(username,password_hash,display_name,account_type,platform_role)
                VALUES (?, 'test','operator','PLATFORM','PLATFORM_ADMIN') RETURNING account_id
                """, UUID.class, "operator_" + phone);
        return adminToken(operator, null);
    }

    private String adminToken(UUID actor, UUID tenant) {
        var client = new JdbcRegisteredClientRepository(jdbc).findByClientId("iam-admin-web");
        return sessions.create(new RefreshTokenStore.NewSession(UUID.randomUUID(), actor, 1, tenant,
                current(jdbc, actor, tenant), "IAM_ADMIN",
                client, "WEB", Set.of("openid", tenant == null ? "platform" : "tenant"), "test"), jwt -> {})
                .accessToken().getTokenValue();
    }

    HttpResponse<String> get(String path, String token, String cookie) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
        if (token != null) request.header("Authorization", "Bearer " + token);
        if (cookie != null) request.header("Cookie", "__Host-iam=" + cookie);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    Map<String, String> parameters(String entry) {
        Map<String, String> parameters = new LinkedHashMap<>();
        boolean business = entry.equals("business");
        parameters.put("client_id", business ? web.getClientId() : "iam-admin-web");
        parameters.put("redirect_uri", business ? "https://app.test/callback" : "https://admin.iam.test:8443/bff/admin/callback");
        parameters.put("response_type", "code");
        parameters.put("scope", business ? "openid" : "openid " + entry);
        parameters.put("state", UUID.randomUUID().toString());
        parameters.put("nonce", UUID.randomUUID().toString());
        parameters.put("code_challenge", "a".repeat(43));
        parameters.put("code_challenge_method", "S256");
        return parameters;
    }

    HttpResponse<String> post(String path, String cookie, Object body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Cookie", "__Host-iam=" + cookie).header("Origin", "https://iam.test")
                .header("X-CSRF-Token", PortalSession.csrf(cookie)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body))).build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> login(String entry, String identifier, String secret) throws Exception {
        return post("/api/auth/login", flows.start(parameters(entry)).cookie(), Map.of("identifier", identifier, "password", secret));
    }

    String cookie(HttpResponse<?> response) {
        return response.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0].substring("__Host-iam=".length());
    }

    HttpResponse<String> token(Map<String, String> params, String secret) throws Exception {
        return token(params, web.getClientId(), secret);
    }

    HttpResponse<String> token(Map<String, String> params, String clientId, String secret) throws Exception {
        return tokenAt("/oauth2/token", params, clientId, secret);
    }

    HttpResponse<String> tokenAt(String path, Map<String, String> params, String clientId, String secret) throws Exception {
        String form = params.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(java.util.stream.Collectors.joining("&"));
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8)))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
    }

    static String encode(String text) { return URLEncoder.encode(text, StandardCharsets.UTF_8); }

    HttpResponse<String> bearerPost(String path, String at, String body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
        if (at != null) request.header("Authorization", "Bearer " + at);
        return http.send(request.header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    HttpResponse<String> switchTenant(String at, UUID target) throws Exception {
        return bearerPost("/api/auth/switch-tenant", at, json.writeValueAsString(Map.of("target_tenant_id", target)));
    }
}
