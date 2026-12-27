package com.iam.admin;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService.Operator;
import com.iam.tenant.MemberService;
import com.iam.token.AccessTokenVerifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
class AdminAccess {
    private final JdbcTemplate jdbc;
    private final AccessTokenVerifier tokens;

    AdminAccess(JdbcTemplate jdbc, AccessTokenVerifier tokens) {
        this.jdbc = jdbc;
        this.tokens = tokens;
    }

    record Identity(UUID actor, UUID tenant, UUID sid, long version, boolean management,
                    long tenantVersion, long membershipVersion) {
        MemberService.Actor tenantOperator() {
            if (!management || tenant == null) throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            // 管理会话的三个版本在签发后固定，服务在取锁后按同一 sid 复查。
            return new MemberService.Actor(actor, tenant, sid);
        }

        Operator platformOperator() {
            if (!management || tenant != null) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
            return new Operator(actor, sid, version);
        }
    }

    enum Scope { PLATFORM, AUDIT, MEMBERS }

    Identity verifyToken(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            throw invalid();
        }
        var claims = tokens.verifyForAudit(authorization.substring(7));
        return new Identity(claims.actor(), claims.tenant(), claims.sid(), claims.version(),
                "IAM_ADMIN".equals(claims.audience()), claims.tenantVersion(), claims.membershipVersion());
    }

    // 验签身份用于失败审计，只有实时授权成功后才可写入认证上下文。
    void authorize(Identity identity, Scope scope, String pathTenant) {
        if (!identity.management() || (scope == Scope.MEMBERS
                ? identity.tenant() == null || !identity.tenant().toString().equals(pathTenant)
                : identity.tenant() != null)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        var sessions = jdbc.query("""
                    SELECT a.account_type, a.platform_role, m.iam_role,
                           EXISTS (SELECT FROM iam_account_tenant other WHERE other.account_id=a.account_id
                                   AND other.tenant_id<>s.tenant_id) AS other_tenant, t.status AS tenant_status, m.status AS member_status,
                           t.tenant_version=? AND s.tenant_version=t.tenant_version AS current_tenant,
                           m.membership_version=? AND s.membership_version=m.membership_version AS current_member,
                           EXISTS (SELECT FROM iam_auth_state_guard
                                   WHERE state_key IN ('iam:account:ver:' || a.account_id::text,
                                       'iam:tenant:' || s.tenant_id::text,
                                       'iam:membership:' || a.account_id::text || ':' || s.tenant_id::text || ':' || s.membership_id::text)) AS blocked,
                           s.status='ACTIVE' AND s.idle_expires_at>now() AND s.absolute_expires_at>now() AS live,
                           a.status='ACTIVE' AS enabled, a.must_change_password,
                           a.account_token_version=? AND s.account_token_version=a.account_token_version AS current_version
                    FROM iam_refresh_session s JOIN iam_account a USING(account_id)
                    LEFT JOIN iam_tenant t ON t.tenant_id=s.tenant_id
                    LEFT JOIN iam_account_tenant m ON m.account_id=a.account_id AND m.tenant_id=s.tenant_id AND m.id=s.membership_id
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
                        return !row.getBoolean("other_tenant") && "TENANT_ADMIN".equals(row.getString("account_type"))
                                && "TENANT_ADMIN".equals(row.getString("iam_role"));
                    }
                    if (!"PLATFORM".equals(row.getString("account_type"))) return false;
                    String role = row.getString("platform_role");
                    return "PLATFORM_SUPER_ADMIN".equals(role)
                            || "PLATFORM_ADMIN".equals(role)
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

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_TOKEN);
    }
}
