package com.iam.identity;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class AccountAccessService {
    public enum Status { ACTIVE, DISABLED }
    /** 管理端可授予的角色。超级管理员仅由数据库创建。 */
    public enum PlatformRole { PLATFORM_ADMIN, PLATFORM_AUDITOR }

    private final JdbcTemplate jdbc;
    private final AccountStatePublisher states;

    public AccountAccessService(JdbcTemplate jdbc, AccountStatePublisher states) {
        this.jdbc = jdbc;
        this.states = states;
    }

    public AccountStatePublisher.Result setStatus(UUID id, Status status) {
        if (status == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return change(id, status, null, null);
    }

    /** actorId 来自管理端已认证的身份。传入 null 角色表示撤销。 */
    public AccountStatePublisher.Result setPlatformRole(UUID actorId, UUID id, PlatformRole role) {
        if (actorId == null) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        return change(id, null, actorId, role);
    }

    private AccountStatePublisher.Result change(UUID id, Status status, UUID actorId, PlatformRole role) {
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        boolean roleChange = status == null;
        String roleName = role == null ? null : role.name();
        return states.change(id, () -> {
            if (roleChange) {
                requireSuperAdmin(actorId, id);
            }
            Target target = lockTarget(id);
            requireEditable(target.role());
            if (role != null && target.tenantAdmin()) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            boolean changed = roleChange ? !Objects.equals(roleName, target.role()) : status != target.status();
            boolean incrementVersion = roleChange || status == Status.DISABLED;
            if (changed && incrementVersion && target.version() == 9_007_199_254_740_991L) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            if (changed && status == Status.DISABLED) {
                requireOtherTenantAdmins(id);
            }
        }, () -> {
            int updated;
            if (roleChange) {
                updated = jdbc.update("""
                        UPDATE iam_account SET platform_role=?, account_token_version=account_token_version+1,
                            updated_at=now() WHERE account_id=? AND platform_role IS DISTINCT FROM ?
                        """, roleName, id, roleName);
            } else {
                updated = jdbc.update("""
                        UPDATE iam_account SET status=?, account_token_version=account_token_version+?,
                            updated_at=now() WHERE account_id=? AND status<>?
                        """, status.name(), status == Status.DISABLED ? 1 : 0, id, status.name());
            }
            if (updated == 1 && status != Status.ACTIVE) {
                return revokeSessions(id, roleChange);
            }
            return List.of();
        });
    }

    static void requireEditable(String currentRole) {
        if ("PLATFORM_SUPER_ADMIN".equals(currentRole)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    private record Target(Status status, String role, boolean tenantAdmin, long version) {}

    private Target lockTarget(UUID id) {
        return jdbc.query("""
                SELECT status, platform_role, account_type, account_token_version
                FROM iam_account WHERE account_id=? FOR UPDATE
                """, (row, index) -> new Target(Status.valueOf(row.getString("status")),
                row.getString("platform_role"), "TENANT_ADMIN".equals(row.getString("account_type")),
                row.getLong("account_token_version")), id).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
    }

    private void requireSuperAdmin(UUID actorId, UUID id) {
        // 互相授撤时按相同顺序锁定操作者和目标。
        jdbc.query("""
                SELECT account_id FROM iam_account WHERE account_id IN (?, ?)
                ORDER BY account_id FOR UPDATE
                """, row -> {}, actorId, id);
        Boolean authorized = jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account a WHERE a.account_id=? AND a.status='ACTIVE'
                    AND a.platform_role='PLATFORM_SUPER_ADMIN' AND NOT a.must_change_password
                    AND NOT EXISTS (
                        SELECT FROM iam_auth_state_guard g
                        WHERE g.state_key='iam:account:ver:' || a.account_id::text))
                """, Boolean.class, actorId);
        if (!Boolean.TRUE.equals(authorized)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    private void requireOtherTenantAdmins(UUID id) {
        // 先锁受影响的租户，再用新快照检查其他管理员，避免并行停用最后两人。
        jdbc.query("""
                SELECT t.tenant_id FROM iam_tenant t JOIN iam_account_tenant m USING(tenant_id)
                WHERE m.account_id=? AND m.status='ACTIVE' AND m.iam_role='TENANT_ADMIN'
                ORDER BY t.tenant_id FOR UPDATE OF t
                """, row -> {}, id);
        Boolean lastAdmin = jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account_tenant m WHERE m.account_id=? AND m.status='ACTIVE'
                    AND m.iam_role='TENANT_ADMIN' AND NOT EXISTS (
                        SELECT FROM iam_account_tenant other JOIN iam_account a USING(account_id)
                        WHERE other.tenant_id=m.tenant_id AND other.account_id<>m.account_id
                        AND other.iam_role='TENANT_ADMIN' AND other.status='ACTIVE' AND a.status='ACTIVE'
                        AND NOT EXISTS (SELECT FROM iam_auth_state_guard g
                            WHERE g.state_key='iam:account:ver:' || a.account_id::text)))
                """, Boolean.class, id);
        if (Boolean.TRUE.equals(lastAdmin)) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
    }

    private List<String> revokeSessions(UUID id, boolean adminOnly) {
        if (!adminOnly) {
            jdbc.update("UPDATE iam_sso_session SET revoked_at=now() WHERE account_id=? AND revoked_at IS NULL", id);
        }
        return jdbc.queryForList("""
                WITH revoked AS (
                    UPDATE iam_refresh_session SET status='REVOKED', revoked_at=now(), revoke_reason=?
                    WHERE account_id=? AND status='ACTIVE' AND (NOT ? OR audience='IAM_ADMIN')
                    RETURNING session_id
                ), tokens AS (
                    UPDATE iam_refresh_token SET revoked_at=now()
                    WHERE session_id IN (SELECT session_id FROM revoked) AND revoked_at IS NULL
                ), queued AS (
                    INSERT INTO iam_auth_state_outbox(state_key, next_retry_at)
                    SELECT 'iam:session:state:' || session_id::text, now()+interval '2 seconds' FROM revoked
                    ON CONFLICT (state_key) DO UPDATE SET next_retry_at=excluded.next_retry_at,
                        updated_at=clock_timestamp(), retry_count=0, last_error=NULL, guard_id=NULL
                    RETURNING state_key
                )
                -- 写入全部会话，只取两行即可区分单会话和批量撤销。
                SELECT state_key FROM queued LIMIT 2
                """, String.class, adminOnly ? "PLATFORM_ROLE_CHANGED" : "ACCOUNT_DISABLED", id, adminOnly);
    }
}
