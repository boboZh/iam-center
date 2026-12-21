package com.iam.token;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.AuthStateCache;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;
import org.springframework.util.Assert;

@Service
public class AuthStateService {
    private static final int PUBLICATION_BATCH_SIZE = 256;
    private static final Logger log = LoggerFactory.getLogger(AuthStateService.class);
    private final AuthStateTransactions transactions;
    private final JdbcTemplate jdbc;
    private final AuthStateCache cache;

    public AuthStateService(AuthStateTransactions transactions, JdbcTemplate jdbc, AuthStateCache cache) {
        this.transactions = transactions;
        this.jdbc = jdbc;
        this.cache = cache;
    }

    /** 建会话、续期或撤销提交后按 sid 重读，不在启动时扫描历史会话。 */
    public boolean publishSession(UUID sessionId) {
        AuthStateTransactions.requireOutsideTransaction();
        Assert.notNull(sessionId, "Missing session id");
        return cache.publishSession(sessionId, () -> jdbc.queryForObject("""
                SELECT json_build_object(
                    'status', status,
                    'idleExpiresAt', floor(extract(epoch FROM idle_expires_at))::bigint,
                    'absoluteExpiresAt', floor(extract(epoch FROM absolute_expires_at))::bigint)::text
                FROM iam_refresh_session WHERE session_id = ?
                """, String.class, sessionId));
    }

    /** 仅在缺键时调用。若 Redis 丢失保护记录，也不能把受保护的数据库快照写回。 */
    public boolean refillMissing(AuthStateKey key) {
        AuthStateTransactions.requireOutsideTransaction();
        return cache.fillMissing(key, () -> key.readUnguardedSnapshot(jdbc));
    }

    public enum Result { PUBLISHED, COMMITTED_PENDING_PUBLICATION }

    /**
     * 两个回调只执行数据库操作。validate 校验权限、业务条件及影响集合，
     * 在准备和变更事务中各执行一次。提交后发布失败时不能重做业务变更。
     */
    public Result change(Collection<AuthStateKey> keys, Runnable validate, Runnable mutate) {
        Assert.notEmpty(keys, "Missing guarded keys");
        Assert.noNullElements(keys, "Missing guarded key");
        Assert.notNull(validate, "Missing validation");
        Assert.notNull(mutate, "Missing mutation");
        List<AuthStateKey> orderedKeys = keys.stream().distinct()
                .sorted(Comparator.comparing(AuthStateKey::value)).toList();
        List<String> names = orderedKeys.stream().map(AuthStateKey::value).toList();
        UUID operation = UUID.randomUUID();

        transactions.execute(names, ordered -> {
            validate.run();
            int inserted = jdbc.update("""
                    INSERT INTO iam_auth_state_guard(state_key, operation_id, existed_before)
                    SELECT k.name, ?, CASE split_part(k.name, ':', 2)
                        WHEN 'account' THEN EXISTS (
                            SELECT FROM iam_account WHERE account_id=split_part(k.name, ':', 4)::uuid)
                        WHEN 'tenant' THEN EXISTS (
                            SELECT FROM iam_tenant WHERE tenant_id=split_part(k.name, ':', 3)::uuid)
                        WHEN 'membership' THEN EXISTS (
                            SELECT FROM iam_account_tenant
                            WHERE account_id=split_part(k.name, ':', 3)::uuid
                              AND tenant_id=split_part(k.name, ':', 4)::uuid)
                        WHEN 'entitlement' THEN EXISTS (
                            SELECT FROM iam_tenant_subscription s JOIN iam_product p ON p.id=s.product_id
                            WHERE s.tenant_id=split_part(k.name, ':', 3)::uuid
                              AND p.product_code=split_part(k.name, ':', 4))
                    END
                    FROM unnest(?::text[]) AS k(name)
                    ON CONFLICT DO NOTHING
                    """, operation, new SqlArrayValue("text", ordered.toArray()));
            if (inserted != ordered.size()) {
                // 已插入的其余键随本事务一起回滚。
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
        });

        try {
            cache.prepareBlock(operation);
            checkOwnership(names, operation);
            for (String key : names) {
                if (!cache.block(key, operation)) {
                    throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                }
            }
        } catch (DataAccessException ex) {
            log.warn("Auth state protection failed for operation {} ({})",
                    operation, ex.getClass().getSimpleName());
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }

        transactions.execute(names, ordered -> {
            checkOwnership(ordered, operation);
            validate.run();
            mutate.run();
            jdbc.update("""
                    INSERT INTO iam_auth_state_outbox(state_key, guard_id, next_retry_at)
                    SELECT k.name, ?, clock_timestamp() + interval '2 seconds' FROM unnest(?::text[]) AS k(name)
                    ON CONFLICT (state_key) DO UPDATE SET guard_id = excluded.guard_id,
                        retry_count = 0, next_retry_at = excluded.next_retry_at, last_error = NULL,
                        created_at = excluded.created_at, updated_at = clock_timestamp()
                    """, operation, new SqlArrayValue("text", ordered.toArray()));
        });

        boolean published = true;
        for (int start = 0; start < orderedKeys.size(); start += PUBLICATION_BATCH_SIZE) {
            int end = Math.min(start + PUBLICATION_BATCH_SIZE, orderedKeys.size());
            try {
                if (!publishBatch(orderedKeys.subList(start, end), operation)) {
                    published = false;
                }
            } catch (DataAccessException | TransactionException ex) {
                log.warn("Auth state publication pending for operation {} ({})",
                        operation, ex.getClass().getSimpleName());
                published = false;
            }
        }
        return published ? Result.PUBLISHED : Result.COMMITTED_PENDING_PUBLICATION;
    }

    private void checkOwnership(List<String> ordered, UUID operation) {
        // ordered 已去重，guard 以 state_key 为主键，计数相等即全部归属本操作。
        Long owned = jdbc.queryForObject("""
                SELECT count(*) FROM iam_auth_state_guard
                WHERE state_key = ANY (?) AND operation_id = ? AND NOT recovering
                """, Long.class, new SqlArrayValue("text", ordered.toArray()), operation);
        if (owned == null || owned != ordered.size()) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
    }

    private boolean publishBatch(List<AuthStateKey> batch, UUID operation) {
        Map<String, String> snapshots = AuthStateKey.readSnapshots(jdbc, batch);
        List<String> released = new ArrayList<>();
        for (AuthStateKey key : batch) {
            String snapshot = snapshots.get(key.value());
            if (snapshot == null) {
                continue;
            }
            try {
                if (cache.release(key.value(), operation, snapshot)) {
                    released.add(key.value());
                }
            } catch (DataAccessException ex) {
                log.warn("Auth state release pending for operation {} ({})",
                        operation, ex.getClass().getSimpleName());
            }
        }

        // Redis IO 全部结束后才开启清理事务。失败键留给补偿任务。
        if (!released.isEmpty()) {
            transactions.execute(released, ordered -> {
                jdbc.update("DELETE FROM iam_auth_state_outbox WHERE state_key = ANY (?) AND guard_id = ?",
                        new SqlArrayValue("text", ordered.toArray()), operation);
                jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key = ANY (?) AND operation_id = ?",
                        new SqlArrayValue("text", ordered.toArray()), operation);
            });
        }
        return released.size() == batch.size();
    }
}
