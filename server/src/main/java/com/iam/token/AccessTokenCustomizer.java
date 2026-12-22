package com.iam.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/** 沿用 POC 的 SAS 授权属性。只从服务端 sid 对应的会话及当前授权推导 AT。 */
@Component
final class AccessTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final String issuer;

    AccessTokenCustomizer(JdbcTemplate jdbc, Clock clock, @Value("${iam.issuer:}") String issuer) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.issuer = issuer;
    }

    private record Session(String account, String tenant, String audience, String clientType,
                           long accountVersion, Long tenantVersion, Long memberVersion, Long entitlementVersion,
                           Instant deadline) {}

    @Override
    public void customize(JwtEncodingContext context) {
        boolean access = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        if (!access && !"id_token".equals(context.getTokenType().getValue())) {
            return;
        }
        var authorization = context.getAuthorization();
        var client = context.getRegisteredClient();
        if (issuer.isBlank() || authorization == null || !client.getId().equals(authorization.getRegisteredClientId())
                || !authorization.getPrincipalName().equals(context.getPrincipal().getName())
                || !(authorization.getAttribute("sid") instanceof String sid)) {
            throw invalidGrant();
        }
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Session session = load(sid, client.getId(), client.getClientId(), authorization.getPrincipalName(), now);
        if (!Objects.equals(session.tenant(), authorization.getAttribute("tenant_id"))) {
            throw invalidGrant();
        }
        if ("WEB".equals(session.clientType())) {
            Set<String> scopes = "IAM_ADMIN".equals(session.audience())
                    ? Set.of("openid", session.tenant() == null ? "platform" : "tenant") : Set.of("openid");
            if (!scopes.equals(authorization.getAuthorizedScopes()) || !scopes.equals(context.getAuthorizedScopes())) {
                throw invalidGrant();
            }
        } else if (!access) {
            throw invalidGrant();
        }

        context.getJwsHeader().algorithm(SignatureAlgorithm.RS256);
        var claims = context.getClaims();
        if (!access) {
            // 保留 SAS 的客户端受众、nonce 和 OIDC 会话字段。
            claims.issuer(issuer).subject(session.account()).issuedAt(now)
                    .expiresAt(now.plus(KeyRotationService.TOKEN_LIFETIME));
            return;
        }
        Instant expiry = session.deadline().truncatedTo(ChronoUnit.SECONDS);
        if (!expiry.isAfter(clock.instant())) {
            throw invalidGrant();
        }
        claims.claims(values -> values.clear());
        claims.issuer(issuer).subject(session.account()).audience(List.of(session.audience()))
                .issuedAt(now).expiresAt(expiry).id(UUID.randomUUID().toString())
                .claim("sid", sid).claim("client_id", client.getClientId()).claim("client_type", session.clientType())
                .claim("account_token_version", session.accountVersion());
        if (session.tenant() != null) {
            claims.claim("tenant_id", session.tenant()).claim("tenant_version", session.tenantVersion())
                    .claim("membership_version", session.memberVersion());
        }
        if (session.entitlementVersion() != null) {
            claims.claim("entitlement_version", session.entitlementVersion());
        }
    }

    private Session load(String sid, String registration, String client, String principal, Instant now) {
        UUID sessionId;
        try {
            sessionId = UUID.fromString(sid);
        } catch (IllegalArgumentException malformed) {
            throw invalidGrant();
        }
        if (!sessionId.toString().equals(sid)) {
            throw invalidGrant();
        }
        // PostgreSQL LEAST 忽略 NULL。管理端无订阅，永久订阅无截止时间。
        var sessions = jdbc.query("""
                SELECT s.account_id, s.tenant_id, s.audience, s.client_type, s.account_token_version,
                       s.tenant_version, s.membership_version, s.entitlement_version,
                       least(?::timestamptz, s.idle_expires_at, s.absolute_expires_at, e.expires_at) AS deadline
                FROM iam_refresh_session s
                JOIN iam_account a USING(account_id)
                JOIN oauth2_registered_client c ON c.client_id=s.client_id
                JOIN iam_client_metadata cm ON cm.registered_client_id=c.id AND cm.client_type=s.client_type
                LEFT JOIN iam_tenant t ON t.tenant_id=s.tenant_id
                LEFT JOIN iam_account_tenant m ON m.tenant_id=s.tenant_id AND m.account_id=s.account_id
                LEFT JOIN iam_product p ON p.id=cm.product_id
                LEFT JOIN iam_tenant_subscription e ON e.product_id=p.id AND e.tenant_id=s.tenant_id
                WHERE s.session_id=? AND c.id=? AND c.client_id=? AND coalesce(a.username,a.phone)=?
                  AND s.status='ACTIVE' AND cm.status='ACTIVE' AND a.status='ACTIVE'
                  AND s.account_token_version=a.account_token_version
                  AND (s.tenant_id IS NULL OR (
                       t.status='ACTIVE' AND t.tenant_version=s.tenant_version AND m.status='ACTIVE'
                       AND m.removed_at IS NULL AND m.membership_version=s.membership_version))
                  AND ((s.audience='IAM_ADMIN' AND cm.product_id IS NULL AND NOT a.must_change_password
                        AND (s.tenant_id IS NULL AND a.platform_role IS NOT NULL
                             OR s.tenant_id IS NOT NULL AND m.iam_role='TENANT_ADMIN'))
                    OR (a.account_type='PERSONAL' AND s.audience=p.product_code AND p.status='ACTIVE'
                        AND e.status='ACTIVE' AND e.entitlement_version=s.entitlement_version AND e.starts_at<=?))
                  AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                       'iam:account:ver:' || s.account_id, 'iam:tenant:' || s.tenant_id,
                       'iam:membership:' || s.account_id || ':' || s.tenant_id,
                       'iam:entitlement:' || s.tenant_id || ':' || p.product_code))
                """, (row, i) -> new Session(row.getString("account_id"), row.getString("tenant_id"),
                row.getString("audience"), row.getString("client_type"), row.getLong("account_token_version"),
                row.getObject("tenant_version", Long.class), row.getObject("membership_version", Long.class),
                row.getObject("entitlement_version", Long.class), row.getTimestamp("deadline").toInstant()),
                Timestamp.from(now.plus(KeyRotationService.TOKEN_LIFETIME)), sessionId,
                registration, client, principal, Timestamp.from(now));
        if (sessions.size() != 1 || !sessions.getFirst().deadline().isAfter(now)) {
            throw invalidGrant();
        }
        return sessions.getFirst();
    }

    private static OAuth2AuthenticationException invalidGrant() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
