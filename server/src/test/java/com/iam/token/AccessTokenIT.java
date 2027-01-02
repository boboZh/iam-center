package com.iam.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.support.ContainerIntegrationTest;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.annotation.Transactional;

import static com.iam.support.Memberships.current;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
@TestPropertySource(properties = "iam.issuer=https://iam.test")
class AccessTokenIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired Clock clock;
    @Autowired AccessTokenCustomizer customizer;
    @Autowired JwtEncoder encoder;
    @Autowired AccessTokenVerifier verifier;
    @Autowired JwkKeyStore keys;

    private final UUID account = UUID.randomUUID();
    private final UUID tenant = UUID.randomUUID();
    private final UUID sid = UUID.randomUUID();
    private final String client = ClientIds.newBusinessClientId();
    private static final String PRINCIPAL = "13800000001";
    private Instant now;
    private RegisteredClient registered;
    private JwtGenerator generator;

    @BeforeEach
    void session() {
        generator = new JwtGenerator(encoder);
        generator.setJwtCustomizer(customizer);
        now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        jdbc.update("""
                INSERT INTO iam_account(account_id,phone,password_hash,display_name,account_type,account_token_version)
                VALUES (?,?,'test','test','PERSONAL',2)
                """, account, PRINCIPAL);
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name,tenant_version) VALUES (?,'acme','t',3)",
                tenant);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,membership_version) VALUES (?,?,4)",
                account, tenant);
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','form') RETURNING id
                """, UUID.class);
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at,entitlement_version)
                VALUES (?,?,?,5)
                """, tenant, product, Timestamp.from(now.minusSeconds(60)));
        var repo = new JdbcRegisteredClientRepository(jdbc);
        registered = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(client)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .redirectUri("https://app.test/callback").scope("openid").build();
        repo.save(registered);
        jdbc.update("""
                INSERT INTO iam_client_metadata(registered_client_id,client_type,product_id)
                VALUES (?,'WEB',?)
                """, registered.getId(), product);
        jdbc.update("INSERT INTO iam_permission_domain VALUES (?,?,1)", product, product);
        jdbc.update("INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)",
                tenant, current(jdbc, account, tenant).id(), product);
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,audience,
                    account_token_version,tenant_version,membership_version,entitlement_version,
                    idle_expires_at,absolute_expires_at,authn_seq,authz_version)
                VALUES (?,?,?,?,?,'WEB','FORM',2,3,4,5,?,?,1,1)
                """, sid, account, tenant, current(jdbc, account, tenant).id(), client, Timestamp.from(now.plusSeconds(3600)),
                Timestamp.from(now.plusSeconds(7200)));
    }

    private Jwt issue() {
        return SasTokens.generate(generator, registered, PRINCIPAL, sid, tenant, Set.of("openid"));
    }

    @Test
    void oidcClientAudienceAndNonceStaySeparateFromAccessClaims() throws Exception {
        var id = SasTokens.generate(generator, registered, PRINCIPAL, sid, tenant, Set.of("openid"),
                new OAuth2TokenType("id_token"));
        assertThat(SignedJWT.parse(id.getTokenValue()).getPayload().toJSONObject())
                .containsEntry("aud", List.of(client)).containsEntry("nonce", "login-nonce")
                .containsEntry("sub", account.toString()).doesNotContainKeys("tenant_id", "account_token_version");
        assertThatThrownBy(() -> verifier.verify(id.getTokenValue(), "FORM")).hasMessage("INVALID_TOKEN");
    }

    @Test
    void businessClaimsAreRawIntegersWithSingleArrayAudienceAndUniqueId() throws Exception {
        Jwt token = issue();
        var signed = SignedJWT.parse(token.getTokenValue());
        assertThat(signed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
        assertThat(signed.getHeader().getKeyID()).isEqualTo(keys.current().active().getKeyID());
        var json = signed.getPayload().toJSONObject();
        assertThat(json).hasSize(16).containsEntry("authz_version", 1L).containsEntry("iss", "https://iam.test")
                .containsEntry("sub", account.toString()).containsEntry("aud", List.of("FORM"))
                .containsEntry("client_id", client).containsEntry("client_type", "WEB")
                .containsEntry("sid", sid.toString()).containsEntry("tenant_id", tenant.toString())
                .containsEntry("iat", token.getIssuedAt().getEpochSecond())
                .containsEntry("exp", token.getIssuedAt().getEpochSecond() + 1800);
        var claims = verifier.verify(token.getTokenValue(), "FORM");
        assertThat(claims.version()).isEqualTo(2);
        assertThat(claims.authzVersion()).isOne();
        assertThat(claims.tenantVersion()).isEqualTo(3);
        assertThat(claims.membership()).isEqualTo(current(jdbc, account, tenant).id());
        assertThat(claims.membershipVersion()).isEqualTo(4);
        assertThat(claims.entitlementVersion()).isEqualTo(5);
        assertThat(issue().getId()).isNotEqualTo(token.getId());
        assertThatThrownBy(() -> verifier.verify(token.getTokenValue(), "OTHER")).hasMessage("INVALID_TOKEN");
        assertThatThrownBy(() -> verifier.verify(token.getTokenValue(), "IAM_ADMIN")).hasMessage("INVALID_TOKEN");
    }

    @Test
    void matchingVersionOfAnotherMembershipCannotValidateSession(@Autowired SessionAuthority authority) throws Exception {
        var payload = SignedJWT.parse(issue().getTokenValue()).getPayload().toJSONObject();
        payload.put("membership_id", UUID.randomUUID().toString());
        var mismatched = verifier.validate(payload);
        assertThatThrownBy(() -> authority.require(mismatched, now, false)).hasMessage("INVALID_TOKEN");
    }

    @Test
    void miniUsesSameClaimsAndDeadlines() {
        jdbc.update("""
                UPDATE iam_client_metadata SET client_type='WECHAT_MINI', wechat_app_id='test',
                    wechat_app_secret_ciphertext=repeat('x',40),wechat_app_secret_key_version=1 WHERE registered_client_id=?
                """, registered.getId());
        jdbc.update("UPDATE iam_refresh_session SET client_type='WECHAT_MINI'");
        registered = RegisteredClient.withId(registered.getId()).clientId(client)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(new AuthorizationGrantType("urn:iam:wechat-mini")).build();
        new JdbcRegisteredClientRepository(jdbc).save(registered);
        var token = SasTokens.generate(generator, registered, PRINCIPAL, sid, tenant, Set.of());
        assertThat(verifier.verify(token.getTokenValue(), "FORM").clientType()).isEqualTo("WECHAT_MINI");
    }

    @Test
    void clipsToSessionOrSubscriptionAndRejectsExpiry() {
        jdbc.update("UPDATE iam_refresh_session SET idle_expires_at=?, absolute_expires_at=?",
                Timestamp.from(now.plusSeconds(900)), Timestamp.from(now.plusSeconds(900)));
        assertThat(issue().getExpiresAt()).isEqualTo(now.plusSeconds(900));
        jdbc.update("UPDATE iam_refresh_session SET idle_expires_at=?", Timestamp.from(now.plusSeconds(600)));
        assertThat(issue().getExpiresAt()).isEqualTo(now.plusSeconds(600));
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=?", Timestamp.from(now.plusSeconds(120)));
        assertThat(issue().getExpiresAt()).isEqualTo(now.plusSeconds(120));
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=?", Timestamp.from(now));
        assertThatThrownBy(this::issue).isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void tenantAdminRequiresRoleAndNoSubscription() throws Exception {
        registered = new JdbcRegisteredClientRepository(jdbc).findByClientId(ClientIds.ADMIN_WEB);
        jdbc.update("DELETE FROM iam_tenant_subscription");
        jdbc.update("""
                UPDATE iam_refresh_session SET client_id='iam-admin-web', audience='IAM_ADMIN', entitlement_version=NULL
                """);
        Set<String> scopes = Set.of("openid","tenant");
        assertThatThrownBy(() -> SasTokens.generate(generator, registered, PRINCIPAL, sid, tenant, scopes))
                .isInstanceOf(OAuth2AuthenticationException.class);
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN'");
        assertThatThrownBy(() -> SasTokens.generate(generator, registered, PRINCIPAL, sid, tenant, scopes))
                .isInstanceOf(OAuth2AuthenticationException.class);
        jdbc.update("UPDATE iam_account SET account_type='TENANT_ADMIN',phone=NULL,username='dedicated' WHERE account_id=?", account);
        var token = SasTokens.generate(generator, registered, "dedicated", sid, tenant, scopes);
        assertThat(SignedJWT.parse(token.getTokenValue()).getPayload().toJSONObject())
                .containsEntry("aud", List.of("IAM_ADMIN")).doesNotContainKeys("membership_id", "entitlement_version");
        assertThat(verifier.verify(token.getTokenValue(), "IAM_ADMIN").tenant()).isEqualTo(tenant);
        assertThatThrownBy(() -> SasTokens.generate(generator, registered, "dedicated", sid, tenant, Set.of("openid","platform")))
                .isInstanceOf(OAuth2AuthenticationException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "UPDATE iam_refresh_session SET status='REVOKED', revoked_at=now()",
            "UPDATE iam_refresh_session SET audience='OTHER'",
            "UPDATE iam_account SET account_token_version=3",
            "UPDATE iam_tenant SET tenant_version=4",
            "UPDATE iam_account_tenant SET membership_version=5",
            "UPDATE iam_tenant_subscription SET entitlement_version=6",
            "UPDATE iam_tenant_subscription SET starts_at=now()+interval '1 day'",
            "UPDATE iam_product SET status='DISABLED'",
            "UPDATE iam_client_metadata SET product_id=NULL WHERE product_id IS NOT NULL",
            "INSERT INTO iam_auth_state_guard SELECT 'iam:entitlement:'||tenant_id||':FORM',gen_random_uuid() FROM iam_tenant"
    })
    void refusesInvalidContextBeforeSigning(String update) {
        jdbc.update(update);
        assertThatThrownBy(this::issue).isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void rejectsMissingMismatchedOrNonRs256Keys() throws Exception {
        var key = keys.current().active();
        var payload = SignedJWT.parse(issue().getTokenValue()).getPayload();
        for (var header : List.of(new JWSHeader.Builder(JWSAlgorithm.RS256).build(),
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("unknown").build(),
                new JWSHeader.Builder(JWSAlgorithm.RS512).keyID(key.getKeyID()).build())) {
            var token = new JWSObject(header, payload);
            token.sign(new RSASSASigner(key));
            assertThatThrownBy(() -> verifier.verify(token.serialize(), "FORM")).hasMessage("INVALID_TOKEN");
        }
    }

    @Test
    void failsClosedOnMissingOrMismatchedAuthorization() {
        for (var wrongSid : List.of(sid, UUID.randomUUID())) {
            assertThatThrownBy(() -> SasTokens.generate(generator, registered, PRINCIPAL, wrongSid,
                    wrongSid.equals(sid) ? UUID.randomUUID() : tenant, Set.of("openid")))
                    .isInstanceOf(OAuth2AuthenticationException.class);
        }
        assertThatThrownBy(() -> SasTokens.generate(generator, registered, "another", sid, tenant, Set.of("openid")))
                .isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void rejectsInvalidSignedPayloads() throws Exception {
        Jwt token = issue();
        for (Object invalid : List.of("FORM", List.of(), List.of("FORM","OTHER"), List.of("OTHER"), List.of(1))) {
            reject(token, claims -> claims.put("aud", invalid));
        }
        for (Object invalid : List.of(0, -1, 1.5, "1", 9_007_199_254_740_992L)) {
            reject(token, claims -> claims.put("tenant_version", invalid));
            reject(token, claims -> claims.put("authz_version", invalid));
        }
        reject(token, claims -> claims.put("iss", "https://other.test"));
        reject(token, claims -> claims.put("sub", "invalid-uuid"));
        reject(token, claims -> claims.put("nbf", now.plusSeconds(60).getEpochSecond()));
        reject(token, claims -> claims.put("iat", now.plusSeconds(60).getEpochSecond()));
        reject(token, claims -> claims.remove("membership_id"));
        reject(token, claims -> claims.put("membership_id", "bad"));
        reject(token, claims -> claims.remove("entitlement_version"));
        reject(token, claims -> claims.remove("client_id"));
        reject(token, claims -> claims.put("exp", now.plusSeconds(3600).getEpochSecond()));
    }

    private void reject(Jwt token, Consumer<Map<String, Object>> change) throws Exception {
        var key = keys.current().active();
        var map = SignedJWT.parse(token.getTokenValue()).getPayload().toJSONObject();
        change.accept(map);
        var signed = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                new Payload(map));
        signed.sign(new RSASSASigner(key));
        assertThatThrownBy(() -> verifier.verify(signed.serialize(), "FORM")).isInstanceOf(BusinessException.class);
    }
}
