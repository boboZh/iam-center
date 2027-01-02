package com.iam.token;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.AuthStateCache;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.infrastructure.AuthorizationBaseline;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/** 复用现有 guard 及补偿队列。命令先在锁内完成权限、回执和版本检查，确定影响集后才申请保护。 */
@Service
public class AuthorizationChanges {
    private static final int THRESHOLD = 500;
    private static final int BATCH = 200;
    private final JdbcTemplate jdbc;
    private final AuthStateTransactions transactions;
    private final AuthStateService states;
    private final AuthStateCache cache;
    private final RefreshTokenStore tokens;
    private final TransactionTemplate revocationBatch;

    public AuthorizationChanges(JdbcTemplate jdbc, AuthStateTransactions transactions, AuthStateService states,
                                AuthStateCache cache, RefreshTokenStore tokens, PlatformTransactionManager manager) {
        this.revocationBatch = new TransactionTemplate(manager);
        this.revocationBatch.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.states = states;
        this.cache = cache;
        this.tokens = tokens;
    }

    public record Target(UUID member, UUID product) {}

    public record Impact(UUID tenant, boolean structural, List<Target> targets) {
        public Impact {
            targets = targets.stream().distinct().sorted(java.util.Comparator.comparing((Target t) -> t.member().toString())
                    .thenComparing(t -> t.product().toString())).toList();
        }

        List<AuthStateKey> keys() {
            var result = new ArrayList<AuthStateKey>();
            if (structural) result.add(AuthStateKey.org(tenant));
            for (Target t : targets) result.add(AuthStateKey.authorization(tenant, t.member(), t.product()));
            return result;
        }
    }

    private static final class Preparation extends RuntimeException {
        final Impact impact;
        Preparation(Impact impact) {
            super(null, null, false, false);
            this.impact = impact;
        }
    }

    /** 必须在首次写入前调用。重放和没有权限变化的命令无需重新进入事务。 */
    public static final class Guard {
        private final Impact expected;
        private boolean checked;
        private boolean replay;

        /** 仅在命令回执已按主体、目标、键和摘要命中后调用。 */
        public void replayed() {
            if (checked) throw conflict();
            replay = true;
        }

        private Guard(Impact expected) { this.expected = expected; }

        public void require(Impact actual) {
            if (replay) throw conflict();
            if (expected == null) {
                if (actual.structural() || !actual.targets().isEmpty()) throw new Preparation(actual);
            } else if (!expected.equals(actual)) throw conflict();
            checked = true;
        }
    }

    public <T> T execute(UUID tenant, Function<Guard,T> command) {
        String lock = "iam:org:authz:" + tenant;
        Impact impact;
        try {
            return transactions.executeWithResult(List.of(lock), ignored -> command.apply(new Guard(null)));
        } catch (Preparation prepared) {
            impact = prepared.impact;
        }
        var keys = impact.keys();
        var names = keys.stream().map(AuthStateKey::value).toList();
        var operation = UUID.randomUUID();
        var revoked = new ArrayList<UUID>();
        boolean large = impact.targets().stream().map(Target::member).distinct().count() > THRESHOLD;
        T result;
        try {
            states.protect(names, operation, () -> {});
            var locks = new ArrayList<>(names);
            locks.add(lock);
            result = transactions.executeWithResult(locks, ordered -> {
                states.checkOwnership(names, operation);
                // 仅当前事务允许复核自己已持有的保护。其他会话和并发操作仍须拒绝。
                jdbc.query("SELECT set_config('iam.current_guard', ?, true)", row -> {}, operation.toString());
                var guard = new Guard(impact);
                T value = command.apply(guard);
                if (!guard.checked && !guard.replay) throw conflict();
                // 锁内先复核策略版本、操作者和回执。重放只发布当前快照，不重复失效。
                if (!guard.replay && !impact.targets().isEmpty()) {
                    long floor = AuthorizationBaseline.interactive(jdbc);
                    if (large) invalidateBatches(impact, floor, revoked);
                    else invalidate(tenant, impact.targets(), floor, revoked);
                }
                states.enqueue(keys, operation);
                return value;
            });
        } catch (RuntimeException failure) {
            // 仅恢复仍属于本次且没有已提交 Outbox 的保护。未知提交由已有补偿队列接管。
            restore(keys, operation, failure);
            if (failure instanceof BusinessException rejected && rejected.code()==ErrorCode.RESOURCE_CONFLICT)
                throw new CommandConflict(CommandConflict.Code.REQUEST_CONFLICT);
            throw failure;
        }
        states.publish(keys, operation);
        tokens.publishRevocations(revoked);
        return result;
    }

    // 外层事务持有策略行和所有目标的状态锁，直到策略提交。内层只锁本批版本及会话，
    // 独立提交撤销和会话 Outbox。若中断，已经完成的批次仍按原恢复约定保留。
    private void invalidateBatches(Impact impact, long floor, List<UUID> revoked) {
        List<Target> targets = impact.targets();
        for (int start = 0; start < targets.size(); start += BATCH) {
            var batch = targets.subList(start, Math.min(start + BATCH, targets.size()));
            revocationBatch.executeWithoutResult(status -> invalidate(impact.tenant(), batch, floor, revoked));
        }
    }

    private static CommandConflict conflict() {
        return new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
    }

    private void restore(List<AuthStateKey> keys, UUID operation, RuntimeException failure) {
        try {
            for (var key : keys) {
                boolean released = cache.recover(key, operation, () -> transactions.executeWithResult(List.of(key.value()), ignored -> {
                    var owned = jdbc.queryForList("""
                            UPDATE iam_auth_state_guard g SET recovering=true
                            WHERE g.state_key=? AND g.operation_id=?
                            AND NOT EXISTS (SELECT FROM iam_auth_state_outbox o WHERE o.state_key=g.state_key AND o.guard_id=g.operation_id)
                            RETURNING existed_before
                            """, Boolean.class, key.value(), operation);
                    if (owned.isEmpty()) throw conflict();
                    String value = AuthStateKey.readSnapshots(jdbc, List.of(key)).get(key.value());
                    if (value == null && !Boolean.TRUE.equals(owned.getFirst())) return AuthStateCache.ABSENT_BEFORE_AND_AFTER;
                    if (value == null) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                    return value;
                }));
                if (released) jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=? AND operation_id=? AND recovering",
                        key.value(), operation);
            }
        } catch (RuntimeException recovery) {
            failure.addSuppressed(recovery);
        }
    }

    private static SqlArrayValue array(List<Target> targets, Function<Target, UUID> field) {
        return new SqlArrayValue("uuid", targets.stream().map(field).toArray());
    }

    private void invalidate(UUID tenant, List<Target> targets, long floor, List<UUID> revoked) {
        jdbc.update("""
                INSERT INTO iam_authz_state AS z(tenant_id,membership_id,product_id,authz_version,reauth_floor)
                SELECT ?,m,p,2,? FROM unnest(?::uuid[],?::uuid[]) t(m,p) ORDER BY m,p
                ON CONFLICT(tenant_id,membership_id,product_id) DO UPDATE SET
                  authz_version=z.authz_version+1,reauth_floor=greatest(z.reauth_floor,excluded.reauth_floor)
                """, tenant, floor, array(targets, Target::member), array(targets, Target::product));
        var sessions = jdbc.queryForList("""
                SELECT s.session_id FROM unnest(?::uuid[],?::uuid[]) t(m,p)
                JOIN iam_product product ON product.id=t.p
                JOIN iam_refresh_session s ON s.membership_id=t.m AND s.audience=product.product_code
                WHERE s.tenant_id=? AND s.status='ACTIVE' ORDER BY s.session_id FOR UPDATE OF s
                """, UUID.class, array(targets, Target::member), array(targets, Target::product), tenant);
        revoked.addAll(tokens.revokeLocked(sessions, "AUTHORIZATION_CHANGED"));
    }

    public List<Target> role(UUID tenant, UUID role, UUID product) {
        return jdbc.query("""
                SELECT g.membership_id,g.product_id FROM iam_member_grant g
                JOIN iam_account_tenant m ON m.tenant_id=g.tenant_id AND m.id=g.membership_id
                WHERE g.tenant_id=? AND g.role_id=? AND (?::uuid IS NULL OR g.product_id=?)
                  AND g.revoked_at IS NULL AND m.status<>'REMOVED'
                """, (r,i) -> new Target(r.getObject(1,UUID.class),r.getObject(2,UUID.class)), tenant, role, product, product);
    }

    public List<Target> newBranch(UUID tenant, List<UUID> parents) {
        return jdbc.query("""
                WITH path AS (SELECT id,depth FROM unnest(?::uuid[]) WITH ORDINALITY AS t(id,depth))
                SELECT DISTINCT g.membership_id,g.product_id FROM iam_member_grant g
                JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                JOIN iam_access_role role ON role.tenant_id=g.tenant_id AND role.id=g.role_id AND role.status='ACTIVE'
                JOIN iam_account_tenant m ON m.tenant_id=g.tenant_id AND m.id=g.membership_id
                WHERE g.tenant_id=? AND g.revoked_at IS NULL AND m.status<>'REMOVED' AND (
                    d.scope_type='TENANT'
                    OR EXISTS (SELECT FROM iam_grant_node n JOIN path root ON root.id=n.node_id
                        WHERE n.tenant_id=g.tenant_id AND n.grant_id=g.id
                          AND (n.purpose='ASSIGN' OR d.scope_type='ORG_SUBTREE' AND EXISTS (
                            SELECT FROM iam_member_node m2 JOIN path manager ON manager.id=m2.node_id
                            WHERE m2.tenant_id=g.tenant_id AND m2.membership_id=g.membership_id
                              AND m2.relation='MANAGE' AND manager.depth>=root.depth)))
                    OR (d.scope_type='ORG_SUBTREE' AND NOT EXISTS (SELECT FROM iam_grant_node n
                        WHERE n.tenant_id=g.tenant_id AND n.grant_id=g.id AND n.purpose='USE')
                        AND EXISTS (SELECT FROM iam_member_node r WHERE r.tenant_id=g.tenant_id
                        AND r.membership_id=g.membership_id AND r.relation='MANAGE' AND r.node_id IN (SELECT id FROM path))))
                """, (r,i) -> new Target(r.getObject(1,UUID.class), r.getObject(2,UUID.class)),
                new SqlArrayValue("uuid", parents.toArray()), tenant);
    }

    // 纯目录提示在提交后合并，同租户只保留一次待同步标记。Redis 不可用不阻塞资料写入。
    private final java.util.Set<UUID> directories = java.util.concurrent.ConcurrentHashMap.newKeySet();

    // 启动后按主键分段补发，覆盖数据库提交与进程内登记之间的崩溃窗口。
    private UUID recoveryCursor;
    private boolean recovered;

    private void recoverDirectories() {
        if (recovered || directories.size() >= 100) return;
        var tenants = jdbc.queryForList("""
                SELECT tenant_id FROM iam_org_state WHERE org_directory_version>1
                  AND (?::uuid IS NULL OR tenant_id>?) ORDER BY tenant_id LIMIT 100
                """, UUID.class, recoveryCursor, recoveryCursor);
        directories.addAll(tenants);
        if (tenants.size()<100) recovered = true;
        else recoveryCursor = tenants.getLast();
    }

    public void directory(UUID tenant) {
        directories.add(tenant);
    }

    @org.springframework.scheduling.annotation.Scheduled(fixedDelayString = "PT1S")
    public synchronized void publishDirectories() {
        recoverDirectories();
        for (UUID tenant : directories.stream().limit(100).toList()) {
            if (!directories.remove(tenant)) continue;
            try {
                var versions = jdbc.queryForList("SELECT org_directory_version FROM iam_org_state WHERE tenant_id=?",
                        Long.class, tenant);
                if (!versions.isEmpty()) cache.directory(tenant, versions.getFirst());
            } catch (org.springframework.dao.DataAccessException unavailable) {
                directories.add(tenant);
                return;
            }
        }
    }
}
