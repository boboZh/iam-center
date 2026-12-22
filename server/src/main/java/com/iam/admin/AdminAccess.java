package com.iam.admin;

import java.text.ParseException;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService.Operator;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
class AdminAccess {
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final String issuer;

    AdminAccess(JdbcTemplate jdbc, Clock clock, @Value("${iam.issuer:}") String issuer) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.issuer = issuer;
    }

    record Identity(UUID actor, UUID tenant, UUID sid, long version, boolean management,
                    long tenantVersion, long membershipVersion) {
        Operator platformOperator() {
            if (!management || tenant != null) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
            return new Operator(actor, sid, version);
        }
    }

    enum Scope { PLATFORM, SUPER, AUDIT, MEMBERS }

    Identity verifyToken(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ") || issuer.isBlank()) {
            throw invalid();
        }
        try {
            var token = SignedJWT.parse(authorization.substring(7));
            var header = token.getHeader();
            String kid = header.getKeyID();
            if (!JWSAlgorithm.RS256.equals(header.getAlgorithm()) || kid == null || kid.isBlank() || kid.indexOf(0) >= 0) {
                throw invalid();
            }
            var keys = jdbc.queryForList("""
                    SELECT public_jwk::text FROM iam_jwk_key WHERE kid=? AND
                    (status='ACTIVE' OR (status='VERIFY_ONLY' AND verify_until > now()))
                    """, String.class, kid);
            if (keys.isEmpty() || !token.verify(new RSASSAVerifier(RSAKey.parse(keys.getFirst())))) {
                throw invalid();
            }
            return validate(token.getPayload().toJSONObject());
        } catch (ParseException | JOSEException | IllegalArgumentException ex) {
            throw invalid();
        }
    }

    private Identity validate(Map<String, Object> claims) {
        if (claims == null || !issuer.equals(claims.get("iss"))
                || !(claims.get("jti") instanceof String jti) || jti.isBlank()) {
            throw invalid();
        }
        long now = clock.instant().getEpochSecond();
        long issued = number(claims.get("iat"));
        long expires = number(claims.get("exp"));
        if (issued > now || expires - issued > 1800
                || claims.containsKey("nbf") && number(claims.get("nbf")) > now) {
            throw invalid();
        }
        UUID actor = uuid(claims.get("sub"));
        UUID sid = uuid(claims.get("sid"));
        long version = version(claims.get("account_token_version"));
        boolean management = List.of("IAM_ADMIN").equals(claims.get("aud"))
                && ClientIds.ADMIN_WEB.equals(claims.get("client_id")) && "WEB".equals(claims.get("client_type"))
                && !claims.containsKey("entitlement_version");
        if (!management) {
            checkBusinessClaims(claims);
        }
        UUID tenant = null;
        long tenantVersion = 0;
        long membershipVersion = 0;
        if (!management || claims.containsKey("tenant_id") || claims.containsKey("tenant_version")
                || claims.containsKey("membership_version")) {
            tenant = uuid(claims.get("tenant_id"));
            tenantVersion = version(claims.get("tenant_version"));
            membershipVersion = version(claims.get("membership_version"));
        }
        if (now >= expires) {
            throw new BusinessException(ErrorCode.TOKEN_EXPIRED);
        }
        return new Identity(actor, tenant, sid, version, management, tenantVersion, membershipVersion);
    }

    // 验签身份用于失败审计，只有实时授权成功后才可写入认证上下文。
    void authorize(Identity identity, Scope scope, String pathTenant) {
        if (!identity.management() || (scope == Scope.MEMBERS
                ? identity.tenant() == null || !identity.tenant().toString().equals(pathTenant)
                : identity.tenant() != null)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        var sessions = jdbc.query("""
                    SELECT a.platform_role, m.iam_role, t.status AS tenant_status, m.status AS member_status,
                           t.tenant_version=? AND s.tenant_version=t.tenant_version AS current_tenant,
                           m.membership_version=? AND s.membership_version=m.membership_version AS current_member,
                           EXISTS (SELECT FROM iam_auth_state_guard
                                   WHERE state_key IN ('iam:account:ver:' || a.account_id::text,
                                       'iam:tenant:' || s.tenant_id::text,
                                       'iam:membership:' || a.account_id::text || ':' || s.tenant_id::text)) AS blocked,
                           s.status='ACTIVE' AND s.idle_expires_at>now() AND s.absolute_expires_at>now() AS live,
                           a.status='ACTIVE' AS enabled, a.must_change_password,
                           a.account_token_version=? AND s.account_token_version=a.account_token_version AS current_version
                    FROM iam_refresh_session s JOIN iam_account a USING(account_id)
                    LEFT JOIN iam_tenant t ON t.tenant_id=s.tenant_id
                    LEFT JOIN iam_account_tenant m ON m.account_id=a.account_id AND m.tenant_id=s.tenant_id
                    WHERE s.session_id=? AND s.account_id=? AND s.audience='IAM_ADMIN' AND s.tenant_id IS NOT DISTINCT FROM ?
                """, (row, i) -> {
                    if (row.getBoolean("blocked")) {
                        throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                    }
                    if (!row.getBoolean("live")) {
                        throw new BusinessException(ErrorCode.SESSION_REVOKED);
                    }
                    if (!row.getBoolean("enabled")) {
                        throw new BusinessException(ErrorCode.ACCOUNT_DISABLED);
                    }
                    if (!row.getBoolean("current_version")) {
                        throw new BusinessException(ErrorCode.ACCOUNT_VERSION_MISMATCH);
                    }
                    if (row.getBoolean("must_change_password")) {
                        throw invalid();
                    }
                    if (scope == Scope.MEMBERS) {
                        if (!"ACTIVE".equals(row.getString("tenant_status"))) {
                            throw new BusinessException(ErrorCode.TENANT_DISABLED);
                        }
                        if (!row.getBoolean("current_tenant")) {
                            throw new BusinessException(ErrorCode.TENANT_VERSION_MISMATCH);
                        }
                        if (!"ACTIVE".equals(row.getString("member_status"))) {
                            throw new BusinessException(ErrorCode.MEMBERSHIP_REVOKED);
                        }
                        if (!row.getBoolean("current_member")) {
                            throw new BusinessException(ErrorCode.MEMBERSHIP_VERSION_MISMATCH);
                        }
                        return "TENANT_ADMIN".equals(row.getString("iam_role"));
                    }
                    String role = row.getString("platform_role");
                    return "PLATFORM_SUPER_ADMIN".equals(role)
                            || scope != Scope.SUPER && "PLATFORM_ADMIN".equals(role)
                            || scope == Scope.AUDIT && "PLATFORM_AUDITOR".equals(role);
                }, identity.tenantVersion(), identity.membershipVersion(), identity.version(),
                identity.sid(), identity.actor(), identity.tenant());
        if (sessions.isEmpty()) {
            throw invalid();
        }
        if (!sessions.getFirst()) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    private static void checkBusinessClaims(Map<String, Object> claims) {
        if (!(claims.get("aud") instanceof List<?> audiences) || audiences.size() != 1
                || !(audiences.getFirst() instanceof String product) || "IAM_ADMIN".equals(product)
                || !product.matches("[A-Z][A-Z0-9_]{0,31}")
                || !(claims.get("client_id") instanceof String client)
                || !client.matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")
                || !("WEB".equals(claims.get("client_type")) || "WECHAT_MINI".equals(claims.get("client_type")))) {
            throw invalid();
        }
        version(claims.get("entitlement_version"));
    }

    private static long version(Object value) {
        long version = number(value);
        if (version == 0) {
            throw invalid();
        }
        return version;
    }

    private static UUID uuid(Object value) {
        if (!(value instanceof String id) || !UUID.fromString(id).toString().equals(id)) {
            throw invalid();
        }
        return UUID.fromString(id);
    }

    private static long number(Object value) {
        if (!(value instanceof Long || value instanceof Integer)) {
            throw invalid();
        }
        long number = ((Number) value).longValue();
        if (number < 0 || number > 9_007_199_254_740_991L) {
            throw invalid();
        }
        return number;
    }

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_TOKEN);
    }
}
