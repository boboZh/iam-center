package com.iam.tenant;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.tenant.MemberService.Actor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
class TenantAdminAccess {
    private record SessionDeadlines(Instant idle, Instant absolute) {}

    private final JdbcTemplate jdbc;
    private final Clock clock;

    TenantAdminAccess(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    void requireAdmin(Actor actor, UUID tenantId, boolean guardedSelf) {
        requireAdmin(actor, tenantId, guardedSelf, ErrorCode.FORBIDDEN_ADMIN_SCOPE);
    }

    void requireRosterAdmin(Actor actor) {
        // 入口鉴权后等待租户锁期间可能刚进入保护态，此时允许稍后重读名单。
        requireAdmin(actor, actor.tenantId(), false, ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    private void requireAdmin(Actor actor, UUID tenantId, boolean guardedSelf, ErrorCode guardedError) {
        boolean guarded = jdbc.query("""
                SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                    'iam:account:ver:' || a.account_id, 'iam:tenant:' || m.tenant_id,
                    CASE WHEN NOT ? THEN 'iam:membership:' || a.account_id || ':' || m.tenant_id || ':' || m.id END))
                FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                JOIN iam_tenant t USING(tenant_id)
                WHERE a.account_id=? AND t.tenant_id=? AND a.status='ACTIVE' AND NOT a.must_change_password
                AND a.account_type='TENANT_ADMIN' AND t.status='ACTIVE' AND m.status='ACTIVE' AND m.iam_role='TENANT_ADMIN'
                AND NOT EXISTS (SELECT FROM iam_account_tenant other
                    WHERE other.account_id=a.account_id AND other.tenant_id<>m.tenant_id)
                """, (row, index) -> row.getBoolean(1), guardedSelf, actor.accountId(), tenantId)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE));
        if (guarded) throw new BusinessException(guardedError);
    }

    void requireSession(Actor actor) {
        // 复核入口实际使用的专用管理会话，不能用同账号另一设备的会话替代。
        if (actor.sid() == null) throw new BusinessException(ErrorCode.SESSION_REVOKED);
        var deadlines = jdbc.query("""
                SELECT s.idle_expires_at, s.absolute_expires_at
                FROM iam_refresh_session s JOIN iam_account a USING(account_id)
                JOIN iam_tenant t USING(tenant_id)
                JOIN iam_account_tenant m ON (m.id,m.account_id,m.tenant_id)=(s.membership_id,s.account_id,s.tenant_id)
                WHERE s.session_id=? AND s.account_id=? AND s.tenant_id=? AND s.audience='IAM_ADMIN'
                  AND s.status='ACTIVE'
                  AND s.account_token_version=a.account_token_version AND s.tenant_version=t.tenant_version
                  AND s.membership_version=m.membership_version AND m.status='ACTIVE' AND m.iam_role='TENANT_ADMIN'
                FOR SHARE OF s
                """, (row, index) -> new SessionDeadlines(row.getTimestamp(1).toInstant(), row.getTimestamp(2).toInstant()),
                actor.sid(), actor.accountId(), actor.tenantId()).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.SESSION_REVOKED));
        // 刷新事务可能持有会话行锁直至到期，必须在取得共享锁后再取当前时间。
        var now = clock.instant();
        if (!now.isBefore(deadlines.idle()) || !now.isBefore(deadlines.absolute())) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
    }
}
