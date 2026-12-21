package com.iam.token;

import java.sql.Timestamp;
import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer.OutboxAlert;
import com.iam.infrastructure.AuthStateCache;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.Assert;

@Service
public class OutboxOperations {
    private static final Logger log = LoggerFactory.getLogger(OutboxOperations.class);
    private static final String SESSION = "iam:session:state:";
    private final JdbcTemplate jdbc;
    private final AuthStateTransactions transactions;
    private final AuthStateCache cache;
    private final AuthStateService states;
    private final int maxAttempts;
    private final int backlogLimit;
    private final int ageLimit;
    private volatile OutboxAlert sample = new OutboxAlert(0, 0, 0);

    public OutboxOperations(JdbcTemplate jdbc, AuthStateTransactions transactions, AuthStateCache cache,
                            AuthStateService states, MeterRegistry registry,
                            @Value("${iam.outbox.max-attempts:12}") int maxAttempts,
                            @Value("${iam.outbox.backlog-limit:100}") int backlogLimit,
                            @Value("${iam.outbox.age-limit-seconds:60}") int ageLimit) {
        Assert.isTrue(maxAttempts > 0 && backlogLimit > 0 && ageLimit > 0, "Invalid outbox thresholds");
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.cache = cache;
        this.states = states;
        this.maxAttempts = maxAttempts;
        this.backlogLimit = backlogLimit;
        this.ageLimit = ageLimit;
        registry.gauge("iam.auth.state.outbox.backlog", this, o -> o.sample.backlog());
        registry.gauge("iam.auth.state.outbox.dead.letters", this, o -> o.sample.deadLetters());
        registry.gauge("iam.auth.state.outbox.oldest.seconds", this, o -> o.sample.oldestSeconds());
    }

    @Scheduled(initialDelayString = "${iam.outbox.scan-delay:PT1M}", fixedDelayString = "${iam.outbox.scan-delay:PT1M}")
    public void scan() {
        sample = jdbc.queryForObject("""
                SELECT count(*), count(*) FILTER (WHERE retry_count >= ?),
                       coalesce(floor(extract(epoch FROM now() - min(created_at))), 0)
                FROM iam_auth_state_outbox
                """, (row, i) -> new OutboxAlert(row.getLong(1), row.getLong(2), row.getLong(3)), maxAttempts);
        if (sample.deadLetters() > 0 || sample.backlog() >= backlogLimit || sample.oldestSeconds() >= ageLimit) {
            log.warn("Outbox alert {}", sample);
        }
    }

    public record Item(String state_key, UUID guard_id, int retry_count, long next_retry_at, String last_error) {}
    public record Page(List<Item> items, long page, int size, long total) {}

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Page list(long page, int size) {
        if (page < 1 || page > 9_007_199_254_740_991L || size < 1 || size > 100) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        long total = jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox", Long.class);
        var items = jdbc.query("""
                SELECT state_key, guard_id, retry_count, floor(extract(epoch FROM next_retry_at)), last_error
                FROM iam_auth_state_outbox ORDER BY created_at, state_key LIMIT ? OFFSET ?
                """, (row, i) -> new Item(row.getString(1), row.getObject(2, UUID.class), row.getInt(3),
                row.getLong(4), row.getString(5)), size, (page - 1) * size);
        return new Page(items, page, size, total);
    }

    private record Claim(String name, UUID operation, int failures, Timestamp stamp) {}

    @Scheduled(initialDelayString = "${iam.outbox.retry-delay:PT1S}", fixedDelayString = "${iam.outbox.retry-delay:PT1S}")
    public void retryDue() {
        AuthStateTransactions.requireOutsideTransaction();
        for (int i = 0; i < 64; i++) {
            Claim claim = claim(null);
            if (claim == null) {
                return;
            }
            attempt(claim);
        }
    }

    public static void validateKey(String name) {
        try {
            if (name.startsWith(SESSION)) {
                sessionId(name);
            } else {
                new AuthStateKey(name);
            }
        } catch (IllegalArgumentException ex) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    public void retry(String name) {
        AuthStateTransactions.requireOutsideTransaction();
        validateKey(name);
        Claim claim = claim(name);
        if (claim == null) {
            throw new BusinessException(ErrorCode.NOT_FOUND);
        }
        ErrorCode failure = attempt(claim);
        if (failure != null) {
            throw new BusinessException(failure);
        }
    }

    // 单条语句领取并提交。进程中断后租期自动结束，手动重试可越过退避和死信阈值。
    private Claim claim(String name) {
        String condition = name == null
                ? "retry_count < ? AND next_retry_at <= now() ORDER BY next_retry_at, state_key LIMIT 1 FOR UPDATE SKIP LOCKED"
                : "state_key = ? FOR UPDATE";
        return jdbc.query("""
                UPDATE iam_auth_state_outbox SET next_retry_at=clock_timestamp()+interval '30 seconds',
                    updated_at=clock_timestamp()
                WHERE state_key = (SELECT state_key FROM iam_auth_state_outbox WHERE %s)
                RETURNING state_key, guard_id, retry_count, updated_at
                """.formatted(condition), row -> row.next() ? new Claim(row.getString(1), row.getObject(2, UUID.class),
                row.getInt(3), row.getTimestamp(4)) : null, name == null ? maxAttempts : name);
    }

    private ErrorCode attempt(Claim claim) {
        ErrorCode failure;
        try {
            if (publish(claim)) {
                return complete(claim) ? null : ErrorCode.RESOURCE_CONFLICT;
            }
            failure = ErrorCode.RESOURCE_CONFLICT;
        } catch (BusinessException ex) {
            failure = ex.code();
        } catch (EmptyResultDataAccessException ex) {
            failure = ErrorCode.NOT_FOUND;
        } catch (IllegalArgumentException ex) {
            failure = ErrorCode.INVALID_REQUEST;
        } catch (DataAccessException | TransactionException ex) {
            failure = ErrorCode.AUTH_STATE_UNAVAILABLE;
        }
        int delay = Math.min(300, 1 << Math.min(claim.failures(), 9));
        jdbc.update("""
                UPDATE iam_auth_state_outbox SET retry_count=least(retry_count::bigint+1,2147483647),
                    next_retry_at=clock_timestamp()+make_interval(secs => ?), last_error=?, updated_at=clock_timestamp()
                WHERE state_key=? AND updated_at=? AND guard_id IS NOT DISTINCT FROM ?
                """, delay, failure.name(), claim.name(), claim.stamp(), claim.operation());
        return failure;
    }

    private static UUID sessionId(String name) {
        UUID id = UUID.fromString(name.substring(SESSION.length()));
        Assert.isTrue(name.equals(SESSION + id), "Invalid session state key");
        return id;
    }

    private boolean publish(Claim claim) {
        if (claim.name().startsWith(SESSION)) {
            return claim.operation() == null && states.publishSession(sessionId(claim.name()));
        }
        var key = new AuthStateKey(claim.name());
        if (claim.operation() == null) {
            return cache.republish(key, () -> key.readUnguardedSnapshot(jdbc)
                    .orElseThrow(() -> new EmptyResultDataAccessException(1)));
        }
        return cache.recover(key, claim.operation(), () -> transactions.executeWithResult(List.of(claim.name()), keys -> {
            // 已提交的 Outbox 才能绕过 guard 超时；允许 Redis 已写成功但数据库清理中断。
            boolean owned = jdbc.queryForObject("""
                    SELECT EXISTS (SELECT FROM iam_auth_state_outbox o
                        LEFT JOIN iam_auth_state_guard g USING (state_key)
                        WHERE o.state_key=? AND o.updated_at=? AND o.guard_id=?
                          AND (g.operation_id IS NULL OR g.operation_id=o.guard_id))
                    """, Boolean.class, claim.name(), claim.stamp(), claim.operation());
            if (!owned) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            return key.readSnapshot(jdbc);
        }));
    }

    private boolean complete(Claim claim) {
        return transactions.executeWithResult(List.of(claim.name()), keys -> {
            int removed = jdbc.update("""
                    DELETE FROM iam_auth_state_outbox
                    WHERE state_key=? AND updated_at=? AND guard_id IS NOT DISTINCT FROM ?
                    """, claim.name(), claim.stamp(), claim.operation());
            if (removed == 1 && claim.operation() != null) {
                jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=? AND operation_id=?",
                        claim.name(), claim.operation());
            }
            return removed == 1;
        });
    }
}
