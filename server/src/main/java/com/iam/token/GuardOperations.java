package com.iam.token;

import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer.GuardAlert;
import com.iam.infrastructure.AuthStateCache;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.Assert;

@Service
public class GuardOperations {
    private static final Logger log = LoggerFactory.getLogger(GuardOperations.class);
    private static final String EXPIRED = "created_at <= now() - make_interval(secs => ?)";
    private final JdbcTemplate jdbc;
    private final AuthStateTransactions transactions;
    private final AuthStateCache cache;
    private final int timeout;
    private volatile long overdue;
    private volatile double oldestSeconds;

    public GuardOperations(JdbcTemplate jdbc, AuthStateTransactions transactions, AuthStateCache cache,
                           MeterRegistry registry, @Value("${iam.guard.timeout-seconds:300}") int timeout) {
        Assert.isTrue(timeout > 0, "Guard timeout must be positive");
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.cache = cache;
        this.timeout = timeout;
        registry.gauge("iam.auth.state.guard.overdue", this, g -> g.overdue);
        registry.gauge("iam.auth.state.guard.oldest.seconds", this, g -> g.oldestSeconds);
    }

    @Scheduled(initialDelayString = "${iam.guard.scan-delay:PT1M}", fixedDelayString = "${iam.guard.scan-delay:PT1M}")
    public void scan() {
        jdbc.query("SELECT count(*) FILTER (WHERE " + EXPIRED + "), "
                + "coalesce(extract(epoch FROM now() - min(created_at)), 0) FROM iam_auth_state_guard", row -> {
            overdue = row.getLong(1);
            oldestSeconds = row.getDouble(2);
        }, timeout);
        if (overdue > 0) {
            log.warn("Overdue auth state guards {}", new GuardAlert(overdue, (long) oldestSeconds));
        }
    }

    public record Guard(String state_key, UUID operation_id, long created_at) {}
    public record Page(List<Guard> items, long page, int size, long total) {}

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Page list(long page, int size) {
        if (page < 1 || page > 9_007_199_254_740_991L || size < 1 || size > 100) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        long total = jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE " + EXPIRED,
                Long.class, timeout);
        var items = jdbc.query("SELECT state_key, operation_id, floor(extract(epoch FROM created_at)) "
                        + "FROM iam_auth_state_guard WHERE " + EXPIRED
                        + " ORDER BY created_at, state_key LIMIT ? OFFSET ?",
                (row, i) -> new Guard(row.getString(1), row.getObject(2, UUID.class), row.getLong(3)),
                timeout, size, (page - 1) * size);
        return new Page(items, page, size, total);
    }

    public void recover(AuthStateKey key, UUID operation) {
        Assert.notNull(operation, "Missing operation id");
        if (!cache.recover(key, operation, () -> claimAndRead(key, operation))) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
        transactions.execute(List.of(key.value()), ignored -> {
            jdbc.update("DELETE FROM iam_auth_state_outbox WHERE state_key=? AND guard_id=?", key.value(), operation);
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=? AND operation_id=? AND recovering",
                    key.value(), operation);
        });
    }

    // 同原变更串行。恢复占用须在 Redis IO 前提交，失败后允许相同操作重试。
    private String claimAndRead(AuthStateKey key, UUID operation) {
        return transactions.executeWithResult(List.of(key.value()), ignored -> {
            int claimed = jdbc.update("UPDATE iam_auth_state_guard SET recovering=true "
                    + "WHERE state_key=? AND operation_id=? AND " + EXPIRED, key.value(), operation, timeout);
            if (claimed == 0) {
                boolean present = jdbc.queryForObject("SELECT EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key=?)",
                        Boolean.class, key.value());
                throw new BusinessException(present ? ErrorCode.RESOURCE_CONFLICT : ErrorCode.NOT_FOUND);
            }
            String state = AuthStateKey.readSnapshots(jdbc, List.of(key)).get(key.value());
            if (state != null) {
                return state;
            }
            // 无快照不能直接解锁。旧 guard 的前态未知，任何待发布记录也必须保留。
            boolean absentBefore = jdbc.queryForObject("""
                    SELECT EXISTS (
                        SELECT FROM iam_auth_state_guard g
                        WHERE g.state_key=? AND g.operation_id=? AND g.existed_before IS FALSE
                          AND NOT EXISTS (SELECT FROM iam_auth_state_outbox o WHERE o.state_key=g.state_key))
                    """, Boolean.class, key.value(), operation);
            if (!absentBefore) {
                throw new BusinessException(ErrorCode.NOT_FOUND);
            }
            return AuthStateCache.ABSENT_BEFORE_AND_AFTER;
        });
    }
}
