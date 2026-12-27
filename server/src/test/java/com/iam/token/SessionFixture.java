package com.iam.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

import com.iam.audit.SecurityAudit;
import com.iam.client.ClientIds;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import com.iam.token.RefreshTokenStore.NewSession;
import com.iam.token.RefreshTokenStore.Tokens;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import static com.iam.support.Memberships.current;

@Import(SessionFixture.Time.class)
abstract class SessionFixture extends ContainerIntegrationTest {
    @TestConfiguration
    static class Time {
        @Bean @Primary
        AdjustableClock adjustableClock(Clock clock) {
            return new AdjustableClock(clock.instant().truncatedTo(ChronoUnit.SECONDS));
        }
    }

    @Autowired JdbcTemplate jdbc;
    @Autowired SecurityAudit audit;
    @Autowired AdjustableClock clock;
    @Autowired RefreshTokenStore store;
    @Autowired StringRedisTemplate redis;
    @Autowired AccessTokenVerifier verifier;
    @Autowired AuthStateTransactions transactions;
    @Autowired SessionAccessTokens access;
    @Autowired OutboxOperations outbox;

    protected static final AtomicLong phones = new AtomicLong(13800000000L);
    protected final UUID account = UUID.randomUUID();
    protected final UUID platformOperator = UUID.randomUUID();
    protected final UUID tenantOperator = UUID.randomUUID();
    protected final UUID tenant = UUID.randomUUID();
    protected final UUID sid = UUID.randomUUID();
    protected RegisteredClient web;
    protected RegisteredClient mini;
    protected RegisteredClient admin;

    @BeforeEach
    void setup() {
        long phone = phones.incrementAndGet();
        jdbc.update("""
                INSERT INTO iam_account(account_id,phone,password_hash,display_name,account_type,
                    account_token_version,platform_role)
                VALUES (?,?,'test','test','PERSONAL',2,'PLATFORM_ADMIN')
                """, account, Long.toString(phone));
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name,tenant_version) VALUES (?,?,'t',3)",
                tenant, "t" + phone);
        jdbc.update("""
                INSERT INTO iam_account_tenant(account_id,tenant_id,membership_version,iam_role)
                VALUES (?,?,4,'TENANT_ADMIN')
                """, account, tenant);
        jdbc.update("""
                INSERT INTO iam_account(account_id,username,password_hash,display_name,account_type,
                    account_token_version,platform_role) VALUES
                (?,?,'test','ops','PLATFORM',2,'PLATFORM_ADMIN'),(?,?,'test','admin','TENANT_ADMIN',2,NULL)
                """, platformOperator, "platform_" + phone, tenantOperator, "tenant_" + phone);
        jdbc.update("""
                INSERT INTO iam_account_tenant(account_id,tenant_id,membership_version,iam_role)
                VALUES (?,?,4,'TENANT_ADMIN')
                """, tenantOperator, tenant);
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','form')
                ON CONFLICT (product_code) DO UPDATE SET status='ACTIVE' RETURNING id
                """, UUID.class);
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at,entitlement_version)
                VALUES (?,?,?,5)
                """, tenant, product, Timestamp.from(clock.instant().minusSeconds(60)));
        var repo = new JdbcRegisteredClientRepository(jdbc);
        admin = repo.findByClientId("iam-admin-web");
        web = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(ClientIds.newBusinessClientId())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).clientSecret(UUID.randomUUID().toString())
                .redirectUri("https://app.test/callback").scope("openid").build();
        mini = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(ClientIds.newBusinessClientId())
                .authorizationGrantType(new AuthorizationGrantType("urn:iam:wechat-mini"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).build();
        repo.save(web);
        repo.save(mini);
        jdbc.update("""
                INSERT INTO iam_client_metadata(registered_client_id,client_type,product_id,wechat_app_id,wechat_app_secret_ciphertext,wechat_app_secret_key_version)
                VALUES (?,'WEB',?,NULL,NULL,NULL),(?,'WECHAT_MINI',?,'app',repeat('x',40),1)
                """, web.getId(), product, mini.getId(), product);
    }

    protected NewSession input(String kind, UUID id) {
        var client = switch (kind) {
            case "WEB" -> web;
            case "WECHAT_MINI" -> mini;
            default -> admin;
        };
        UUID actor = switch (kind) {
            case "platform" -> platformOperator;
            case "tenant" -> tenantOperator;
            default -> account;
        };
        return new NewSession(id, actor, 2, kind.equals("platform") ? null : tenant,
                kind.equals("platform") ? null : current(jdbc, actor, tenant), client == admin ? "IAM_ADMIN" : "FORM", client, client == mini ? "WECHAT_MINI" : "WEB",
                client == admin ? Set.of("openid", kind) : client.getScopes(), "Android private");
    }

    protected Tokens create(String kind) {
        return store.create(input(kind, sid), jwt -> {});
    }
}
