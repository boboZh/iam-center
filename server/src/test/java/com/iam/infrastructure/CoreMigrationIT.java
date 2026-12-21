package com.iam.infrastructure;

import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
@TestPropertySource(properties = "spring.flyway.target=2")
class CoreMigrationIT extends ContainerIntegrationTest {

    @Autowired
    private JdbcTemplate jdbc;

    private UUID account;
    private UUID tenant;
    private UUID product;

    @BeforeEach
    void createMembershipAndProduct() {
        account = jdbc.queryForObject("""
                INSERT INTO iam_account (phone, password_hash, display_name, account_type)
                VALUES ('13800000000', 'test-hash', 'Alice', 'PERSONAL') RETURNING account_id
                """, UUID.class);
        tenant = jdbc.queryForObject("""
                INSERT INTO iam_tenant (tenant_code, tenant_name) VALUES ('shop', '门店') RETURNING tenant_id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_account_tenant (account_id, tenant_id) VALUES (?, ?)", account, tenant);
        product = jdbc.queryForObject("""
                INSERT INTO iam_product (product_code, product_name) VALUES ('REPORT', '报表') RETURNING id
                """, UUID.class);
    }

    @Test
    void removedMembershipKeepsPreferenceAndCannotBeReinserted() {
        jdbc.update("INSERT INTO iam_recent_tenant (account_id, product_id, tenant_id) VALUES (?, ?, ?)",
                account, product, tenant);
        jdbc.update("""
                UPDATE iam_account_tenant SET status = 'REMOVED', removed_at = now(),
                    membership_version = membership_version + 1 WHERE account_id = ? AND tenant_id = ?
                """, account, tenant);
        assertThat(jdbc.queryForObject("""
                SELECT tenant_id FROM iam_recent_tenant WHERE account_id = ? AND product_id = ?
                """, UUID.class, account, product)).isEqualTo(tenant);
        assertThatThrownBy(() -> jdbc.update(
                "INSERT INTO iam_account_tenant (account_id, tenant_id) VALUES (?, ?)", account, tenant))
                .isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void removalRequiresTimestamp() {
        assertThatThrownBy(() -> jdbc.update(
                "UPDATE iam_account_tenant SET status = 'REMOVED' WHERE account_id = ?", account))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void preferenceRequiresMatchingMembership() {
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO iam_recent_tenant (account_id, product_id, tenant_id) VALUES (?, ?, ?)
                """, account, product, UUID.randomUUID())).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void adminAudienceIsReserved() {
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO iam_product (product_code, product_name) VALUES ('IAM_ADMIN', '管理')
                """)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void permanentSubscriptionIsUniquePerTenantAndProduct() {
        String sql = """
                INSERT INTO iam_tenant_subscription (tenant_id, product_id, starts_at) VALUES (?, ?, now())
                """;
        jdbc.update(sql, tenant, product);
        assertThatThrownBy(() -> jdbc.update(sql, tenant, product)).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void subscriptionEndMustFollowStart() {
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO iam_tenant_subscription (tenant_id, product_id, starts_at, expires_at)
                VALUES (?, ?, now(), now())
                """, tenant, product)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void oneAccountCannotBindTwoOpenIdsInSameApp() {
        bind(account, "app1", "openid1");
        bind(account, "app2", "openid1");
        assertThatThrownBy(() -> bind(account, "app1", "openid2")).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void oneOpenIdCannotBindTwoAccountsInSameApp() {
        UUID other = jdbc.queryForObject("""
                INSERT INTO iam_account (phone, password_hash, display_name, account_type)
                VALUES ('13900000000', 'test-hash', 'Bob', 'PERSONAL') RETURNING account_id
                """, UUID.class);
        bind(account, "app1", "openid1");
        assertThatThrownBy(() -> bind(other, "app1", "openid1")).isInstanceOf(DuplicateKeyException.class);
    }

    private void bind(UUID owner, String app, String openId) {
        jdbc.update("""
                INSERT INTO iam_external_identity (account_id, provider, app_id, openid)
                VALUES (?, 'WECHAT_MINI', ?, ?)
                """, owner, app, openId);
    }

    private RegisteredClient registerWebClient(String clientId) {
        var client = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://example.test/callback")
                .scope("openid")
                .build();
        new JdbcRegisteredClientRepository(jdbc).save(client);
        return client;
    }

    @Test
    void springAuthorizationServerCanReadAndWriteAllThreeTables() {
        var clients = new JdbcRegisteredClientRepository(jdbc);
        var client = registerWebClient("cli_report");
        assertThat(clients.findByClientId(client.getClientId()).getId()).isEqualTo(client.getId());
        var consents = new JdbcOAuth2AuthorizationConsentService(jdbc, clients);
        String principal = account.toString();
        consents.save(OAuth2AuthorizationConsent.withId(client.getId(), principal).scope("openid").build());
        assertThat(consents.findById(client.getId(), principal).getScopes()).containsExactly("openid");

        var authorizations = new JdbcOAuth2AuthorizationService(jdbc, clients);
        var authorization = OAuth2Authorization.withRegisteredClient(client)
                .principalName(principal)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute("tenant_id", tenant.toString())
                .build();
        authorizations.save(authorization);
        assertThat(authorizations.findById(authorization.getId()).getAttributes())
                .containsEntry("tenant_id", tenant.toString());
    }

    @Test
    void sasCannotPersistRawRefreshToken() {
        var client = registerWebClient("cli_report");
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO oauth2_authorization
                    (id, registered_client_id, principal_name, authorization_grant_type, refresh_token_value)
                VALUES ('auth', ?, 'alice', 'authorization_code', 'test-token')
                """, client.getId())).isInstanceOf(DataIntegrityViolationException.class);
    }

    @ParameterizedTest
    @CsvSource({"WEB,wx_app,secret_ref", "WECHAT_MINI,,secret_ref", "WECHAT_MINI,wx_app,' '"})
    void rejectsInconsistentClientMetadata(String type, String app, String secretRef) {
        var client = registerWebClient("cli_report");
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO iam_client_metadata
                    (registered_client_id, product_id, client_type, wechat_app_id, wechat_app_secret_ref)
                VALUES (?, ?, ?, ?, ?)
                """, client.getId(), product, type, app, secretRef)).isInstanceOf(DataIntegrityViolationException.class);
    }

    private UUID createSession(String clientId, String audience, UUID tenantId,
                               Integer tenantVersion, Integer membershipVersion, Integer entitlementVersion) {
        return jdbc.queryForObject("""
                INSERT INTO iam_refresh_session
                    (session_id, account_id, tenant_id, client_id, client_type, audience,
                     account_token_version, tenant_version, membership_version, entitlement_version,
                     idle_expires_at, absolute_expires_at)
                VALUES (gen_random_uuid(), ?, ?, ?, 'WEB', ?, 1, ?, ?, ?,
                        now() + interval '1 hour', now() + interval '1 day')
                RETURNING session_id
                """, UUID.class, account, tenantId, clientId, audience,
                tenantVersion, membershipVersion, entitlementVersion);
    }

    @Test
    void adminSessionsUseOnlyApplicableVersions() {
        registerWebClient("iam-admin-web");
        createSession("iam-admin-web", "IAM_ADMIN", null, null, null, null);
        createSession("iam-admin-web", "IAM_ADMIN", tenant, 1, 1, null);
        assertThatThrownBy(() -> createSession("iam-admin-web", "IAM_ADMIN", tenant, 1, 1, 1))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @ParameterizedTest
    @CsvSource({",1,1", "1,,1", "1,1,", "1,1,0"})
    void businessSessionRequiresCompletePositiveVersions(Integer tenantVersion, Integer membershipVersion,
                                                          Integer entitlementVersion) {
        registerWebClient("cli_report");
        assertThatThrownBy(() -> createSession("cli_report", "REPORT", tenant,
                tenantVersion, membershipVersion, entitlementVersion))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void rotationKeepsConsumedHistoryAndOnlyOneCurrentToken() {
        registerWebClient("cli_report");
        UUID session = createSession("cli_report", "REPORT", tenant, 1, 1, 1);
        String insert = """
                INSERT INTO iam_refresh_token (session_id, token_hash, issued_at, expires_at)
                VALUES (?, ?, now(), now() + interval '1 hour')
                """;
        jdbc.update(insert, session, "a".repeat(64));
        jdbc.update("UPDATE iam_refresh_token SET consumed_at = now() WHERE session_id = ?", session);
        jdbc.update(insert, session, "b".repeat(64));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_token WHERE session_id = ?",
                Integer.class, session)).isEqualTo(2);
        assertThatThrownBy(() -> jdbc.update(insert, session, "c".repeat(64)))
                .isInstanceOf(DuplicateKeyException.class);
    }
}
