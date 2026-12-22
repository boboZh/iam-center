package com.iam.identity;

import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AccountAccessService {
    public enum Status { ACTIVE, DISABLED }
    /** 管理端可授予的角色。超级管理员仅由数据库创建。 */
    public enum PlatformRole { PLATFORM_ADMIN, PLATFORM_AUDITOR }

    private final JdbcTemplate jdbc;
    private final AccountStatePublisher states;

    private final AccountPasswordEncoder encoder;

    public AccountAccessService(JdbcTemplate jdbc, AccountStatePublisher states, AccountPasswordEncoder encoder) {
        this.jdbc = jdbc;
        this.states = states;
        this.encoder = encoder;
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

    public record PasswordReset(String initialPassword, boolean mustChangePassword,
                                AccountStatePublisher.Result publication) {
        @Override
        public String toString() {
            return "PasswordReset[mustChangePassword=" + mustChangePassword + ", publication=" + publication + "]";
        }
    }

    /** 平台完成身份核验后调用。本人改密走旧密码校验流程。 */
    public PasswordReset resetPassword(UUID actorId, UUID id) {
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        if (actorId == null || actorId.equals(id)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        // 在保护和行锁之外完成 bcrypt，持锁后复核策略和权限。
        requirePlatformOperator(actorId, false);
        AccountPasswordPolicy policy = jdbc.query("SELECT account_type FROM iam_account WHERE account_id=?",
                (row, index) -> AccountPasswordPolicy.valueOf(row.getString(1)), id).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
        String password = policy.generate();
        String hash = encoder.encode(policy, password);
        AtomicBoolean mustChange = new AtomicBoolean();
        var publication = states.change(id, () -> {
            lockAccounts(actorId, id);
            requirePlatformOperator(actorId, false);
            Target target = lockTarget(id);
            requireEditable(target.role());
            if (target.policy() != policy || target.version() == 9_007_199_254_740_991L) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
        }, () -> {
            // 与成员角色变更串行，按写入时的实际角色确定强制改密标记。
            jdbc.query("""
                    SELECT id FROM iam_account_tenant WHERE account_id=? ORDER BY tenant_id FOR UPDATE
                    """, row -> {}, id);
            mustChange.set(jdbc.queryForObject("""
                    UPDATE iam_account SET password_hash=?, account_token_version=account_token_version+1,
                        must_change_password=(account_type='TENANT_ADMIN' OR platform_role IS NOT NULL OR EXISTS (
                            SELECT FROM iam_account_tenant WHERE account_id=? AND status='ACTIVE'
                                AND iam_role='TENANT_ADMIN')),
                        updated_at=now() WHERE account_id=? RETURNING must_change_password
                    """, Boolean.class, hash, id, id));
            return revokeSessions(id, Revocation.PASSWORD_RESET);
        });
        return new PasswordReset(password, mustChange.get(), publication);
    }

    private AccountStatePublisher.Result change(UUID id, Status status, UUID actorId, PlatformRole role) {
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        boolean roleChange = status == null;
        String roleName = role == null ? null : role.name();
        return states.change(id, () -> {
            if (roleChange) {
                lockAccounts(actorId, id);
                requirePlatformOperator(actorId, true);
            }
            Target target = lockTarget(id);
            requireEditable(target.role());
            if (role != null && target.policy() == AccountPasswordPolicy.TENANT_ADMIN) {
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
                return revokeSessions(id, roleChange ? Revocation.PLATFORM_ROLE_CHANGED : Revocation.ACCOUNT_DISABLED);
            }
            return List.of();
        });
    }

    static void requireEditable(String currentRole) {
        if ("PLATFORM_SUPER_ADMIN".equals(currentRole)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    private record Target(Status status, String role, AccountPasswordPolicy policy, long version) {}

    private Target lockTarget(UUID id) {
        return jdbc.query("""
                SELECT status, platform_role, account_type, account_token_version
                FROM iam_account WHERE account_id=? FOR UPDATE
                """, (row, index) -> new Target(Status.valueOf(row.getString("status")),
                row.getString("platform_role"), AccountPasswordPolicy.valueOf(row.getString("account_type")),
                row.getLong("account_token_version")), id).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
    }

    private void lockAccounts(UUID actorId, UUID id) {
        // 互相授撤时按相同顺序锁定操作者和目标。
        jdbc.query("""
                SELECT account_id FROM iam_account WHERE account_id IN (?, ?)
                ORDER BY account_id FOR UPDATE
                """, row -> {}, actorId, id);
    }

    /** 在业务事务内复核已认证操作者，提交前禁止并发撤权或停用。 */
    // 受控发布会捕获二次校验拒绝并提交补偿，不能将外层事务标记为仅回滚。
    @Transactional(propagation = Propagation.MANDATORY, noRollbackFor = BusinessException.class)
    public void lockPlatformAdmin(UUID actorId) {
        jdbc.query("SELECT account_id FROM iam_account WHERE account_id=? FOR SHARE", row -> {}, actorId);
        requirePlatformOperator(actorId, false);
    }

    private void requirePlatformOperator(UUID actorId, boolean superOnly) {
        Boolean authorized = jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account a WHERE a.account_id=? AND a.status='ACTIVE'
                    AND (a.platform_role='PLATFORM_SUPER_ADMIN' OR (NOT ? AND a.platform_role='PLATFORM_ADMIN'))
                    AND NOT a.must_change_password
                    AND NOT EXISTS (
                        SELECT FROM iam_auth_state_guard g
                        WHERE g.state_key='iam:account:ver:' || a.account_id::text))
                """, Boolean.class, actorId, superOnly);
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
                            WHERE g.state_key IN (
                                'iam:account:ver:' || a.account_id::text,
                                'iam:membership:' || a.account_id::text || ':' || other.tenant_id::text))))
                """, Boolean.class, id);
        if (Boolean.TRUE.equals(lastAdmin)) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
    }

    private enum Revocation { PLATFORM_ROLE_CHANGED, ACCOUNT_DISABLED, PASSWORD_RESET }

    private List<String> revokeSessions(UUID id, Revocation reason) {
        boolean adminOnly = reason == Revocation.PLATFORM_ROLE_CHANGED;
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
                """, String.class, reason.name(), id, adminOnly);
    }
}
