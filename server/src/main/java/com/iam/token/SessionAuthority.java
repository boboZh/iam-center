package com.iam.token;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.stereotype.Component;

/** 签发及已验签 AT 的会话校验共用同一份实时授权查询。 */
@Component
final class SessionAuthority {
    private final JdbcTemplate jdbc;

    SessionAuthority(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    record Session(String registration, String principal, String account, String tenant, UUID membership, String audience, String clientType,
                   long accountVersion, Long tenantVersion, Long memberVersion, Long entitlementVersion, Long authzVersion,
                   Instant deadline, Instant subscriptionExpiresAt, long authenticationSequence, boolean authorizationGuarded) {
        void requireValidAt(Instant now, boolean refresh) {
            // AT 的最早截止时间仍用于限制签发。仅刷新需要区分订阅自然到期。
            if (refresh && subscriptionExpiresAt != null && !now.isBefore(subscriptionExpiresAt)) {
                throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            }
            if (!deadline.isAfter(now)) {
                throw invalidGrant();
            }
            // 有效会话遇到短时组织或授权保护时可原凭证重试。已撤销或到期的会话仍按原规则拒绝。
            if (authorizationGuarded) {
                throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            }
        }
    }

    Session loadForIssuance(String sid, String client, Instant now, boolean refresh) {
        Session session = load(sid, client, now, false);
        session.requireValidAt(now, refresh);
        return session;
    }

    private Session load(String sid, String client, Instant now, boolean changingAccount) {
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
                SELECT c.id,coalesce(a.username,a.phone) AS principal,s.account_id, s.tenant_id, s.membership_id, s.audience, s.client_type, s.account_token_version,
                       s.tenant_version, s.membership_version, s.entitlement_version,s.authz_version, e.expires_at AS subscription_expires_at,
                       least(?::timestamptz, s.idle_expires_at, s.absolute_expires_at, e.expires_at) AS deadline,
                       s.authn_seq, p.id IS NOT NULL AND EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                           'iam:org:authz:' || s.tenant_id,
                           'iam:authz:' || s.tenant_id || ':' || s.membership_id || ':' || p.id)) AS authorization_guarded
                FROM iam_refresh_session s
                JOIN iam_account a USING(account_id)
                JOIN oauth2_registered_client c ON c.client_id=s.client_id
                JOIN iam_client_metadata cm ON cm.registered_client_id=c.id AND cm.client_type=s.client_type
                LEFT JOIN iam_tenant t ON t.tenant_id=s.tenant_id
                LEFT JOIN iam_account_tenant m ON m.tenant_id=s.tenant_id AND m.account_id=s.account_id AND m.id=s.membership_id
                LEFT JOIN iam_product p ON p.id=cm.product_id
                LEFT JOIN iam_tenant_subscription e ON e.product_id=p.id AND e.tenant_id=s.tenant_id
                LEFT JOIN iam_authz_state z ON z.tenant_id=s.tenant_id AND z.membership_id=s.membership_id AND z.product_id=p.id
                WHERE s.session_id=? AND c.client_id=?
                  AND s.status='ACTIVE' AND a.status='ACTIVE'
                  AND s.account_token_version=a.account_token_version
                  AND ((s.tenant_id IS NULL AND s.membership_id IS NULL) OR (
                       t.status='ACTIVE' AND t.tenant_version=s.tenant_version AND m.status='ACTIVE'
                       AND m.removed_at IS NULL AND m.membership_version=s.membership_version))
                  AND ((s.audience='IAM_ADMIN' AND cm.product_id IS NULL AND NOT a.must_change_password
                        AND (s.tenant_id IS NULL AND a.account_type='PLATFORM' AND a.platform_role IS NOT NULL
                             OR s.tenant_id IS NOT NULL AND a.account_type='TENANT_ADMIN' AND m.iam_role='TENANT_ADMIN'
                                AND NOT EXISTS (SELECT FROM iam_account_tenant other
                                    WHERE other.account_id=a.account_id AND other.tenant_id<>s.tenant_id)))
                    OR (a.account_type='PERSONAL' AND s.authz_version=z.authz_version AND s.authn_seq>z.reauth_floor
                        AND s.audience=p.product_code AND p.status='ACTIVE'
                        AND e.status='ACTIVE' AND e.entitlement_version=s.entitlement_version AND e.starts_at<=?))
                  AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                       CASE WHEN NOT ? THEN 'iam:account:ver:' || s.account_id END,
                       'iam:tenant:' || s.tenant_id,
                       'iam:membership:' || s.account_id || ':' || s.tenant_id || ':' || s.membership_id::text,
                       'iam:entitlement:' || s.tenant_id || ':' || p.product_code))
                """, (row, i) -> new Session(row.getString("id"), row.getString("principal"),
                row.getString("account_id"), row.getString("tenant_id"), row.getObject("membership_id", UUID.class),
                row.getString("audience"), row.getString("client_type"), row.getLong("account_token_version"),
                row.getObject("tenant_version", Long.class), row.getObject("membership_version", Long.class),
                row.getObject("entitlement_version", Long.class), row.getObject("authz_version", Long.class), row.getTimestamp("deadline").toInstant(),
                Optional.ofNullable(row.getTimestamp("subscription_expires_at")).map(Timestamp::toInstant).orElse(null),
                row.getLong("authn_seq"), row.getBoolean("authorization_guarded")),
                Timestamp.from(now.plus(KeyRotationService.TOKEN_LIFETIME)), sessionId,
                client, Timestamp.from(now), changingAccount);
        if (sessions.size() != 1) {
            throw invalidGrant();
        }
        return sessions.getFirst();
    }

    Session require(AccessTokenVerifier.Claims claims, Instant now, boolean changingAccount) {
        if (now.getEpochSecond() >= claims.expiresAt()) {
            throw new BusinessException(ErrorCode.TOKEN_EXPIRED);
        }
        Session current;
        try {
            current = load(claims.sid().toString(), claims.clientId(), now, changingAccount);
            current.requireValidAt(now, false);
        } catch (OAuth2AuthenticationException rejected) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
        if (!current.account().equals(claims.actor().toString())
                || !java.util.Objects.equals(current.tenant(), claims.tenant() == null ? null : claims.tenant().toString())
                || current.entitlementVersion() != null && !current.membership().equals(claims.membership())
                || !current.audience().equals(claims.audience()) || !current.clientType().equals(claims.clientType())
                || current.accountVersion() != claims.version()
                || current.tenant() != null && (current.tenantVersion() != claims.tenantVersion()
                    || current.memberVersion() != claims.membershipVersion())
                || current.entitlementVersion() != null && !java.util.Objects.equals(current.authzVersion(), claims.authzVersion())
                || !java.util.Objects.equals(current.entitlementVersion(), claims.entitlementVersion())) {
            throw new BusinessException(ErrorCode.INVALID_TOKEN);
        }
        return current;
    }

    private static OAuth2AuthenticationException invalidGrant() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
