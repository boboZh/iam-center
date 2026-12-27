package com.iam.identity;

import java.util.List;
import java.util.UUID;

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
        return change(id, status, operator);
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
        AuthorizationReadFailure.check(() -> requirePlatformOperator(operator.accountId()));
        AccountPasswordPolicy policy = AuthorizationReadFailure.read(() -> jdbc.query(
                "SELECT account_type FROM iam_account WHERE account_id=?",
                (row, index) -> AccountPasswordPolicy.valueOf(row.getString(1)), id))
                .stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
        if (policy == AccountPasswordPolicy.PERSONAL) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        String password = policy.generate();
        String hash = encoder.encode(policy, password);
        var publication = states.change(id, () -> {
            lockOperator(operator, id);
            Target target = AuthorizationReadFailure.read(() -> lockTarget(id));
            requireEditable(target.role());
            if (target.policy() != policy || target.version() == 9_007_199_254_740_991L) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
        }, () -> {
            jdbc.update("""
                    UPDATE iam_account SET password_hash=?, account_token_version=account_token_version+1,
                        must_change_password=true, updated_at=now() WHERE account_id=?
                    """, hash, id);
            return revokeSessions(id, Revocation.PASSWORD_RESET);
        });
        return new PasswordReset(password, true, publication);
    }

    private AccountStatePublisher.Result change(UUID id, Status status, Operator operator) {
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return states.change(id, () -> {
            lockOperator(operator, id);
            Target target = AuthorizationReadFailure.read(() -> lockTarget(id));
            requireEditable(target.role());
            boolean changed = status != target.status();
            if (changed && status == Status.DISABLED && target.version() == 9_007_199_254_740_991L) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            if (changed && status == Status.DISABLED && target.policy() == AccountPasswordPolicy.TENANT_ADMIN) {
                requireOtherTenantAdmins(id);
            }
        }, () -> {
            int updated = jdbc.update("""
                    UPDATE iam_account SET status=?, account_token_version=account_token_version+?,
                        updated_at=now() WHERE account_id=? AND status<>?
                    """, status.name(), status == Status.DISABLED ? 1 : 0, id, status.name());
            if (updated == 1 && status != Status.ACTIVE) {
                return revokeSessions(id, Revocation.ACCOUNT_DISABLED);
            }
            return List.of();
        });
    }

    static void requireEditable(String currentRole) {
        if ("PLATFORM_SUPER_ADMIN".equals(currentRole)) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    private record Credential(String hash, AccountPasswordPolicy policy, String role, boolean mustChangePassword,
                              String phone) {
        @Override public String toString() { return "Credential[REDACTED]"; }
    }

    private Credential credential(UUID id, long version) {
        Credential original = jdbc.query("""
                SELECT password_hash,account_type,platform_role,must_change_password,phone FROM iam_account
                WHERE account_id=? AND status='ACTIVE' AND account_token_version=?
                """, (row, i) -> new Credential(row.getString("password_hash"),
                        AccountPasswordPolicy.valueOf(row.getString("account_type")),
                        row.getString("platform_role"), row.getBoolean("must_change_password"), row.getString("phone")), id, version)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.SESSION_REVOKED));
        requireEditable(original.role());
        return original;
    }

    /** 来自已认证的本人会话。发码接口不接受客户端指定手机号。 */
    public String firstPasswordPhone(UUID id, long version) {
        var original = credential(id, version);
        if (original.policy() != AccountPasswordPolicy.PERSONAL) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        if (original.hash() != null) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        return original.phone();
    }

    public record PasswordOwner(UUID id, long version) {}

    /** 仅在找回验证码消费成功后，按已核验的号码定位已有密码的个人账号。 */
    public PasswordOwner passwordOwner(String verifiedPhone) {
        return jdbc.query("""
                SELECT account_id,account_token_version FROM iam_account
                WHERE phone=? AND account_type='PERSONAL' AND status='ACTIVE' AND password_hash IS NOT NULL
                """, (row, i) -> new PasswordOwner(row.getObject(1, UUID.class), row.getLong(2)), verifiedPhone)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.INVALID_CREDENTIALS));
    }

    public void setFirstPassword(UUID id, long version, String verifiedPhone, String newPassword, Runnable verifySession) {
        var original = credential(id, version);
        if (original.policy() != AccountPasswordPolicy.PERSONAL || !verifiedPhone.equals(original.phone())) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        if (original.hash() != null) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        writePassword(id, version, original, newPassword, verifySession, Revocation.PASSWORD_CHANGED);
    }

    public void resetPersonalPassword(PasswordOwner owner, String verifiedPhone, String newPassword, Runnable verifyFlow) {
        var original = credential(owner.id(), owner.version());
        if (original.policy() != AccountPasswordPolicy.PERSONAL || original.hash() == null
                || !verifiedPhone.equals(original.phone())) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        // 短信找回成功后原密码必须失效，普通自助改密仍沿用原策略。
        if (encoder.matches(newPassword, original.hash())) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        writePassword(owner.id(), owner.version(), original, newPassword, verifyFlow, Revocation.PASSWORD_RESET);
    }

    /** 本人凭旧密码改密；来源验证在写保护前和提交前各执行一次。 */
    public void changePassword(UUID id, long version, String oldPassword, String newPassword, Runnable verifySource) {
        Credential original = credential(id, version);
        if (!encoder.matches(oldPassword, original.hash())) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        if (original.mustChangePassword() && encoder.matches(newPassword, original.hash())) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        writePassword(id, version, original, newPassword, verifySource, Revocation.PASSWORD_CHANGED);
    }

    private void writePassword(UUID id, long version, Credential original, String newPassword, Runnable verifySource,
                               Revocation reason) {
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
                        SELECT password_hash IS NOT DISTINCT FROM ? AND must_change_password=?
                            AND phone IS NOT DISTINCT FROM ? FROM iam_account WHERE account_id=?
                        """, Boolean.class, original.hash(), original.mustChangePassword(), original.phone(), id);
                if (current.policy() != original.policy() || version == 9_007_199_254_740_991L || !unchanged) {
                    throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                }
                verifySource.run();
            }, () -> {
                jdbc.update("""
                        UPDATE iam_account SET password_hash=?,must_change_password=false,
                            account_token_version=account_token_version+1,updated_at=now() WHERE account_id=?
                        """, hash, id);
                return revokeSessions(id, reason);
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
    void lockOperator(Operator operator, UUID target) {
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
            requirePlatformOperator(actor);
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
        lockOperator(operator, null);
    }

    /** 在业务事务内复核已认证操作者，提交前禁止并发撤权或停用。 */
    // 受控发布会捕获二次校验拒绝并提交补偿，不能将外层事务标记为仅回滚。
    @Transactional(propagation = Propagation.MANDATORY, noRollbackFor = BusinessException.class)
    public void lockPlatformAdmin(UUID actorId) {
        AuthorizationReadFailure.check(() -> {
            jdbc.query("SELECT account_id FROM iam_account WHERE account_id=? FOR SHARE", row -> {}, actorId);
            requirePlatformOperator(actorId);
        });
    }

    private void requirePlatformOperator(UUID actorId) {
        Boolean authorized = jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account a WHERE a.account_id=? AND a.status='ACTIVE'
                    AND a.account_type='PLATFORM' AND a.platform_role IN ('PLATFORM_SUPER_ADMIN','PLATFORM_ADMIN')
                    AND NOT a.must_change_password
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
                        AND a.account_type='TENANT_ADMIN' AND other.iam_role='TENANT_ADMIN' AND other.status='ACTIVE' AND a.status='ACTIVE'
                        AND NOT EXISTS (SELECT FROM iam_account_tenant extra
                            WHERE extra.account_id=a.account_id AND extra.tenant_id<>other.tenant_id)
                        AND NOT EXISTS (SELECT FROM iam_auth_state_guard g
                            WHERE g.state_key IN (
                                'iam:account:ver:' || a.account_id::text,
                                'iam:membership:' || a.account_id::text || ':' || other.tenant_id::text || ':' || other.id::text))))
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

    private enum Revocation { ACCOUNT_DISABLED, PASSWORD_RESET, PASSWORD_CHANGED, LOGOUT_ALL }

    private List<String> revokeSessions(UUID id, Revocation reason) {
        jdbc.update("UPDATE iam_sso_session SET revoked_at=now() WHERE account_id=? AND revoked_at IS NULL", id);
        return jdbc.queryForList("""
                WITH revoked AS (
                    UPDATE iam_refresh_session SET status='REVOKED', revoked_at=now(), revoke_reason=?
                    WHERE account_id=? AND status='ACTIVE'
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
                """, String.class, reason.name(), id);
    }
}
