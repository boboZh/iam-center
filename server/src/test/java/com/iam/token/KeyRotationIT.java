package com.iam.token;

import java.time.Clock;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.IamApplication;
import com.iam.common.BusinessException;
import com.iam.identity.AccountAccessService;
import com.iam.identity.AccountAccessService.Operator;
import com.iam.infrastructure.SigningKeyVerifier;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@AutoConfigureMockMvc(print = org.springframework.boot.test.autoconfigure.web.servlet.MockMvcPrint.NONE)
@TestPropertySource(properties = "iam.issuer=https://iam.test")
class KeyRotationIT extends ContainerIntegrationTest {
    private static final String ROTATE = "/api/admin/keys/rotate";
    @Autowired JdbcTemplate jdbc;
    @Autowired MockMvc mvc;
    @Autowired Clock clock;
    @Autowired JwkKeyStore keys;
    @Autowired JwtEncoder encoder;
    @Autowired AccessTokenCustomizer customizer;
    @Autowired AccessTokenVerifier tokens;
    @Autowired ConfigurableEnvironment environment;
    @Autowired KeyRotationService rotations;
    @Autowired TransactionTemplate tx;
    @Autowired AccountAccessService access;
    @MockitoSpyBean SigningKeyVerifier verifier;

    private Operator operator;
    private String bearer;

    @BeforeEach
    void session() throws Exception {
        UUID actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false, platform_role='PLATFORM_ADMIN'
                WHERE username='platform_admin' RETURNING account_id
                """, UUID.class);
        operator = new Operator(actor, UUID.randomUUID(), 1);
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,client_id,client_type,audience,
                    account_token_version,idle_expires_at,absolute_expires_at)
                VALUES (?,?,'iam-admin-web','WEB','IAM_ADMIN',1,now()+interval '1 day',now()+interval '2 days')
                """, operator.sessionId(), actor);
        bearer = "Bearer " + signPlatformToken();
    }

    private String signPlatformToken() {
        var generator = new JwtGenerator(encoder);
        generator.setJwtCustomizer(customizer);
        var admin = new JdbcRegisteredClientRepository(jdbc).findByClientId("iam-admin-web");
        return SasTokens.generate(generator, admin, "platform_admin", operator.sessionId(), null,
                Set.of("openid", "platform")).getTokenValue();
    }

    @Test
    void secondServerPicksUpRotationImmediatelyAndRetiresOnSchedule() throws Exception {
        var properties = new HashMap<String, Object>();
        for (String name : List.of("spring.datasource.url", "spring.datasource.username", "spring.datasource.password",
                "spring.data.redis.host", "spring.data.redis.port", "spring.data.redis.database", "spring.data.redis.username",
                "spring.data.redis.password", "IAM_JWK_KEK", "iam.issuer")) {
            properties.put(name, environment.getRequiredProperty(name));
        }
        properties.put("server.port", 0);
        properties.put("server.address", "127.0.0.1");
        properties.put("iam.jwk.refresh-delay", "PT0.5S");
        // 第二个 Web 服务独立启动、独立连接池和缓存，仅共享测试数据库、Redis 和外置 KEK。
        try (var peer = new SpringApplicationBuilder(IamApplication.class)
                .initializers(ctx -> ctx.getEnvironment().getPropertySources()
                        .addFirst(new MapPropertySource("peer", properties))).run()) {
            int port = ((ServletWebServerApplicationContext) peer).getWebServer().getPort();
            var http = new TestRestTemplate();
            String base = "http://127.0.0.1:" + port;
            String path = base + "/.well-known/jwks.json";
            String old = keys.current().active().getKeyID();
            assertThat(JWKSet.parse(http.getForObject(path, String.class)).getKeyByKeyId(old)).isNotNull();
            mvc.perform(post(ROTATE).header("Authorization", bearer)).andExpect(status().isOk());
            var published = JWKSet.parse(http.getForObject(path, String.class));
            assertThat(published.getKeyByKeyId(old)).isNotNull();
            assertThat(published.getKeyByKeyId(keys.current().active().getKeyID())).isNotNull();
            for (String authorization : List.of(bearer, "Bearer " + signPlatformToken())) {
                var headers = new HttpHeaders();
                headers.set("Authorization", authorization);
                assertThat(http.exchange(base + "/api/admin/keys", HttpMethod.GET,
                        new HttpEntity<>(headers), String.class).getStatusCode()).isEqualTo(HttpStatus.OK);
            }
            jdbc.update("UPDATE iam_jwk_key SET verify_until=now() WHERE kid=?", old);
            await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                    assertThat(jdbc.queryForObject("SELECT status FROM iam_jwk_key WHERE kid=?", String.class, old))
                            .isEqualTo("RETIRED"));
            assertThat(JWKSet.parse(http.getForObject(path, String.class)).getKeyByKeyId(old)).isNull();
        }
    }

    @Test
    void platformTokensInteroperateAcrossInstancesAndRejectRetiredKey() throws Exception {
        var old = bearer.substring(7);
        var original = SignedJWT.parse(old);
        assertThat(original.getPayload().toJSONObject()).containsEntry("aud", List.of("IAM_ADMIN"))
                .doesNotContainKeys("tenant_id","tenant_version","membership_version","entitlement_version");
        var time = new AdjustableClock(clock.instant());
        var second = new AccessTokenVerifier(jdbc, verifier, time, "https://iam.test");
        var next = rotations.rotate(operator);
        String current = signPlatformToken();
        assertThat(SignedJWT.parse(current).getHeader().getKeyID()).isEqualTo(next.kid());
        var jwks = JWKSet.parse(mvc.perform(get("/.well-known/jwks.json")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
        for (var jwt : List.of(original, SignedJWT.parse(current))) {
            var publicKey = jwks.getKeyByKeyId(jwt.getHeader().getKeyID()).toRSAKey();
            assertThat(publicKey.isPrivate()).isFalse();
            assertThat(jwt.verify(new RSASSAVerifier(publicKey))).isTrue();
        }
        // 轮换和签发可能跨秒。先明确验证签发前拒绝，再同步第二实例的模拟时钟。
        var issuedAt = SignedJWT.parse(current).getJWTClaimsSet().getIssueTime().toInstant();
        time.advance(Duration.between(time.instant(), issuedAt.minusSeconds(1)));
        assertThatThrownBy(() -> second.verify(current, "IAM_ADMIN")).hasMessage("INVALID_TOKEN");
        time.advance(Duration.between(time.instant(), clock.instant()));
        for (var instance : List.of(tokens, second)) {
            assertThat(instance.verify(old, "IAM_ADMIN").actor()).isEqualTo(operator.accountId());
            assertThat(instance.verify(current, "IAM_ADMIN").sid()).isEqualTo(operator.sessionId());
        }
        time.advance(Duration.between(time.instant(), original.getJWTClaimsSet().getExpirationTime().toInstant()));
        assertThatThrownBy(() -> second.verify(old, "IAM_ADMIN")).isInstanceOf(BusinessException.class);
        time.advance(Duration.between(time.instant(), next.activatedAt().plusSeconds(1800)));
        new JwkKeyStore(jdbc, time, environment, verifier).refresh();
        assertThatThrownBy(() -> tokens.verify(old, "IAM_ADMIN")).hasMessage("INVALID_TOKEN");
        assertThat(tokens.verify(current, "IAM_ADMIN").sid()).isEqualTo(operator.sessionId());
    }

    @Test
    void publishesOnlyPublicFieldsAcrossRotation() throws Exception {
        var original = keys.current().active().getKeyID();
        assertThat(publishedKids()).contains(original);
        var next = rotations.rotate(operator);
        assertThat(publishedKids()).contains(original, next.kid());
        jdbc.update("UPDATE iam_jwk_key SET verify_until=now() WHERE kid=?", original);
        keys.refresh();
        assertThat(publishedKids()).contains(next.kid()).doesNotContain(original);
    }

    private List<String> publishedKids() throws Exception {
        var body = mvc.perform(get("/.well-known/jwks.json")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        var json = new com.fasterxml.jackson.databind.ObjectMapper().readTree(body);
        assertThat(json.size()).isOne();
        var ids = new java.util.ArrayList<String>();
        for (var jwk : json.required("keys")) {
            assertThat(jwk.fieldNames()).toIterable().containsOnly("kid","kty","n","e","alg","use");
            assertThat(jwk.required("kty").asText()).isEqualTo("RSA");
            assertThat(jwk.required("alg").asText()).isEqualTo("RS256");
            ids.add(jwk.required("kid").asText());
        }
        return ids;
    }

    @Test
    void damagedActiveKeyReturnsServiceUnavailable() throws Exception {
        jdbc.update("UPDATE iam_jwk_key SET kek_ref='invalid' WHERE status='ACTIVE'");
        try {
            mvc.perform(get("/.well-known/jwks.json")).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"))
                    .andExpect(jsonPath("$.request_id").isString())
                    .andExpect(jsonPath("$.keys").doesNotExist());
        } finally {
            jdbc.update("UPDATE iam_jwk_key SET kek_ref='IAM_JWK_KEK' WHERE status='ACTIVE'");
        }
    }

    @Test
    void rotatesOnlyForPlatformAdminAndAuditsBothOutcomes() throws Exception {
        String previous = keys.current().active().getKeyID();
        mvc.perform(post(ROTATE).header("Authorization", bearer)).andExpect(status().isOk())
                .andExpect(jsonPath("$", org.hamcrest.Matchers.aMapWithSize(4)))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.kid").value(org.hamcrest.Matchers.not(previous)))
                .andExpect(jsonPath("$.activated_at").isNumber())
                .andExpect(jsonPath("$.verify_until").value(org.hamcrest.Matchers.nullValue()));
        String next = keys.current().active().getKeyID();
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_AUDITOR' WHERE account_id=?", operator.accountId());
        mvc.perform(post(ROTATE).header("Authorization", bearer)).andExpect(status().isForbidden());
        mvc.perform(post(ROTATE)).andExpect(status().isUnauthorized());
        assertThat(keys.current().active().getKeyID()).isEqualTo(next);
        assertThat(jdbc.queryForList("""
                SELECT result FROM iam_audit_log WHERE action='KEY_ROTATE' AND actor_id=?
                """, String.class, operator.accountId())).contains("SUCCESS","FAILURE");
    }

    @Test
    void corruptedInsertRollsBackAndOriginalKeyStillSigns() throws Exception {
        String previous = keys.current().active().getKeyID();
        jdbc.execute("""
                CREATE FUNCTION corrupt_key() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN NEW.private_key_ciphertext='x'::bytea; RETURN NEW; END $$;
                CREATE TRIGGER damage BEFORE INSERT ON iam_jwk_key FOR EACH ROW EXECUTE FUNCTION corrupt_key()
                """);
        try {
            mvc.perform(post(ROTATE).header("Authorization", bearer)).andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$.code").value("AUTH_STATE_UNAVAILABLE"));
            assertThat(keys.loadUncached().active().getKeyID()).isEqualTo(previous);
            assertThat(jdbc.queryForObject("SELECT verify_until IS NULL FROM iam_jwk_key WHERE kid=?",
                    Boolean.class, previous)).isTrue();
        } finally {
            jdbc.execute("DROP TRIGGER damage ON iam_jwk_key; DROP FUNCTION corrupt_key()");
        }
    }

    @Test
    void shortenedWindowRollsBackBothRows() throws Exception {
        var previous = keys.current().active().getKeyID();
        jdbc.execute("""
                CREATE FUNCTION shorten_window() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN NEW.verify_until=NEW.verify_until-interval '1 minute'; RETURN NEW; END $$;
                CREATE TRIGGER shorten BEFORE UPDATE ON iam_jwk_key FOR EACH ROW EXECUTE FUNCTION shorten_window()
                """);
        try {
            mvc.perform(post(ROTATE).header("Authorization", bearer)).andExpect(status().isServiceUnavailable());
            assertThat(keys.loadUncached().active().getKeyID()).isEqualTo(previous);
        } finally {
            jdbc.execute("DROP TRIGGER shorten ON iam_jwk_key; DROP FUNCTION shorten_window()");
        }
    }

    @Test
    void twoInstancesSeeCommitAndRetireAtBoundary() {
        var time = new AdjustableClock(clock.instant().truncatedTo(ChronoUnit.SECONDS));
        var first = new JwkKeyStore(jdbc, time, environment, verifier);
        var second = new JwkKeyStore(jdbc, time, environment, verifier);
        var previous = second.current().active().toPublicJWK();
        var next = new KeyRotationService(jdbc, tx, first, access, time).rotate(operator);
        assertThat(second.current().active().getKeyID()).isEqualTo(next.kid());
        time.advance(Duration.ofSeconds(1799));
        first.refresh();
        assertThat(second.current().publicKeys()).contains(previous);
        time.advance(Duration.ofSeconds(1));
        assertThat(second.current().publicKeys()).doesNotContain(previous);
        second.refresh();
        first.refresh();
        assertThat(jdbc.queryForObject("""
                SELECT status='RETIRED' AND retired_at=verify_until FROM iam_jwk_key WHERE kid=?
                """, Boolean.class, previous.getKeyID())).isTrue();
        assertThat(first.current().publicKeys()).isEqualTo(second.current().publicKeys());
    }

    @Test
    void onlyOneConcurrentRotationCommits() throws Exception {
        var generated = new CyclicBarrier(2);
        doAnswer(invocation -> {
            generated.await(10, TimeUnit.SECONDS);
            return invocation.callRealMethod();
        }).when(verifier).generate(any());
        try (var workers = Executors.newFixedThreadPool(2)) {
            var first = workers.submit(this::rotate);
            var second = workers.submit(this::rotate);
            assertThat(List.of(first.get(20, TimeUnit.SECONDS), second.get(20, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder("ACTIVE", "RESOURCE_CONFLICT");
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_jwk_key WHERE status='ACTIVE'", Integer.class))
                .isOne();
    }

    private String rotate() {
        try {
            rotations.rotate(operator);
            return "ACTIVE";
        } catch (BusinessException failure) {
            return failure.code().name();
        }
    }
}
