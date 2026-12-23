package com.iam.identity;

import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import com.iam.common.AuthorizationReadFailure;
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

    /** 由管理入口从已认证的平台会话构造，不从业务请求体读取。 */
    public record Operator(UUID accountId, UUID sessionId, long version) {
        public Operator {
            if (accountId == null || sessionId == null || version < 1) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
        }
    }

    public AccountStatePublisher.Result setStatus(Operator operator, UUID id, Status status) {
        if (status == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        // 包括幂等启用。拒绝发生在创建目标保护记录之前。
        if (operator == null || operator.accountId().equals(id)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        return change(id, status, operator, null);
    }

    /** 传入 null 角色表示撤销。 */
    public AccountStatePublisher.Result setPlatformRole(Operator operator, UUID id, PlatformRole role) {
        return change(id, null, operator, role);
    }

    public record PasswordReset(String initialPassword, boolean mustChangePassword,
                                AccountStatePublisher.Result publication) {
        @Override
        public String toString() {
            return "PasswordReset[mustChangePassword=" + mustChangePassword + ", publication=" + publication + "]";
        }
    }

    /** 平台完成身份核验后调用。本人改密走旧密码校验流程。 */
    public PasswordReset resetPassword(Operator operator, UUID id) {
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        if (operator == null || operator.accountId().equals(id)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        // 在保护和行锁之外完成 bcrypt，持锁后复核策略和权限。
        AuthorizationReadFailure.check(() -> requirePlatformOperator(operator.accountId(), false));
        AccountPasswordPolicy policy = jdbc.query("SELECT account_type FROM iam_account WHERE account_id=?",
                (row, index) -> AccountPasswordPolicy.valueOf(row.getString(1)), id).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
        String password = policy.generate();
        String hash = encoder.encode(policy, password);
        AtomicBoolean mustChange = new AtomicBoolean();
        var publication = states.change(id, () -> {
            lockOperator(operator, id, false);
            Target target = AuthorizationReadFailure.read(() -> lockTarget(id));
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

    private AccountStatePublisher.Result change(UUID id, Status status, Operator operator, PlatformRole role) {
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        boolean roleChange = status == null;
        String roleName = role == null ? null : role.name();
        return states.change(id, () -> {
            lockOperator(operator, id, roleChange);
            Target target = AuthorizationReadFailure.read(() -> lockTarget(id));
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

    /** 本人凭旧密码改密；来源验证在写保护前和提交前各执行一次。 */
    public void changePassword(UUID id, long version, String oldPassword, String newPassword, Runnable verifySource) {
        record Credential(String hash, AccountPasswordPolicy policy, String role, boolean mustChangePassword) {}
        Credential original = jdbc.query("""
                SELECT password_hash,account_type,platform_role,must_change_password FROM iam_account
                WHERE account_id=? AND status='ACTIVE' AND account_token_version=?
                """, (row, i) -> new Credential(row.getString("password_hash"),
                        AccountPasswordPolicy.valueOf(row.getString("account_type")),
                        row.getString("platform_role"), row.getBoolean("must_change_password")), id, version)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.SESSION_REVOKED));
        requireEditable(original.role());
        if (!encoder.matches(oldPassword, original.hash())) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        if (original.mustChangePassword() && encoder.matches(newPassword, original.hash())) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        String hash;
        try { hash = encoder.encode(original.policy(), newPassword); }
        catch (IllegalArgumentException invalid) { throw new BusinessException(ErrorCode.INVALID_REQUEST); }
        try {
            states.change(id, () -> {
                Target current = lockTarget(id);
                requireEditable(current.role());
                if (current.version() != version || current.status() != Status.ACTIVE) {
                    throw new BusinessException(ErrorCode.SESSION_REVOKED);
                }
                boolean unchanged = jdbc.queryForObject("""
                        SELECT password_hash=? AND must_change_password=? FROM iam_account WHERE account_id=?
                        """, Boolean.class, original.hash(), original.mustChangePassword(), id);
                if (current.policy() != original.policy() || version == 9_007_199_254_740_991L || !unchanged) {
                    throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                }
                verifySource.run();
            }, () -> {
                jdbc.update("""
                        UPDATE iam_account SET password_hash=?,must_change_password=false,
                            account_token_version=account_token_version+1,updated_at=now() WHERE account_id=?
                        """, hash, id);
                return revokeSessions(id, Revocation.PASSWORD_CHANGED);
            });
        } catch (BusinessException rejected) {
            if (rejected.code() == ErrorCode.RESOURCE_CONFLICT) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            throw rejected;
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

    // 建号只锁操作者。其余写入按统一顺序锁账号，再锁原会话，持锁至本次事务结束。
    @Transactional(propagation = Propagation.MANDATORY)
    void lockOperator(Operator operator, UUID target, boolean superOnly) {
        if (operator == null) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        UUID actor = operator.accountId();
        AuthorizationReadFailure.check(() -> {
            if (target == null) {
                // 建号不会修改操作者。与成员建号共享读锁，避免和新手机号的唯一索引互等。
                // 共享锁仍阻止并发停用、改密和撤权，直至本事务结束。
                jdbc.query("SELECT account_id FROM iam_account WHERE account_id=? FOR SHARE", row -> {}, actor);
            } else {
                jdbc.query("""
                        SELECT account_id FROM iam_account WHERE account_id IN (?, ?)
                        ORDER BY account_id FOR UPDATE
                        """, row -> {}, actor, target);
            }
            jdbc.query("""
                    SELECT session_id FROM iam_refresh_session WHERE session_id=? AND account_id=? FOR SHARE
                    """, row -> {}, operator.sessionId(), actor);
            requirePlatformOperator(actor, superOnly);
            // 锁等待可能跨过过期时间，不能用事务开始时的 now()。
            Boolean current = jdbc.queryForObject("""
                    SELECT EXISTS (
                        SELECT FROM iam_refresh_session s JOIN iam_account a USING(account_id)
                        WHERE s.session_id=? AND s.account_id=? AND s.audience='IAM_ADMIN' AND s.tenant_id IS NULL
                        AND s.status='ACTIVE' AND s.idle_expires_at>clock_timestamp()
                        AND s.absolute_expires_at>clock_timestamp()
                        AND s.account_token_version=? AND a.account_token_version=s.account_token_version)
                    """, Boolean.class, operator.sessionId(), actor, operator.version());
            if (!Boolean.TRUE.equals(current)) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
        });
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void lockPlatformSession(Operator operator) {
        lockOperator(operator, null, false);
    }

    /** 在业务事务内复核已认证操作者，提交前禁止并发撤权或停用。 */
    // 受控发布会捕获二次校验拒绝并提交补偿，不能将外层事务标记为仅回滚。
    @Transactional(propagation = Propagation.MANDATORY, noRollbackFor = BusinessException.class)
    public void lockPlatformAdmin(UUID actorId) {
        AuthorizationReadFailure.check(() -> {
            jdbc.query("SELECT account_id FROM iam_account WHERE account_id=? FOR SHARE", row -> {}, actorId);
            requirePlatformOperator(actorId, false);
        });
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

    /** 仅由已认证入口调用。两阶段都在账号状态锁和账号行锁内复核来源凭证。 */
    public void logoutAll(UUID id, long version, Runnable verifySource) {
        try {
            states.change(id, () -> {
                Target target = lockTarget(id);
                if (target.version() != version || target.status() != Status.ACTIVE) {
                    throw new BusinessException(ErrorCode.SESSION_REVOKED);
                }
                if (version == 9_007_199_254_740_991L) {
                    throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                }
                verifySource.run();
            }, () -> {
                int changed = jdbc.update("""
                        UPDATE iam_account SET account_token_version=account_token_version+1,updated_at=now()
                        WHERE account_id=? AND account_token_version=?
                        """, id, version);
                if (changed != 1) {
                    throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                }
                var pending = revokeSessions(id, Revocation.LOGOUT_ALL);
                boolean complete = jdbc.queryForObject("""
                        SELECT account_token_version=? AND status='ACTIVE'
                           AND NOT EXISTS (SELECT FROM iam_refresh_session WHERE account_id=? AND status='ACTIVE')
                           AND NOT EXISTS (SELECT FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL)
                           AND NOT EXISTS (SELECT FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                                           WHERE s.account_id=? AND r.revoked_at IS NULL)
                        FROM iam_account WHERE account_id=?
                        """, Boolean.class, version + 1, id, id, id, id);
                if (!complete) {
                    throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                }
                return pending;
            });
        } catch (BusinessException rejection) {
            // 保护冲突时不可确认全局退出。登录接口的错误集不暴露运维冲突。
            if (rejection.code() == ErrorCode.RESOURCE_CONFLICT) {
                throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            }
            throw rejection;
        }
    }

    private enum Revocation { PLATFORM_ROLE_CHANGED, ACCOUNT_DISABLED, PASSWORD_RESET, PASSWORD_CHANGED, LOGOUT_ALL }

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
