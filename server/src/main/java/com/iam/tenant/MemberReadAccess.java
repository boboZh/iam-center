package com.iam.tenant;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

@Component
class MemberReadAccess {
    record Scope(UUID tenant, String product) {}

    private static final DefaultRedisScript<Long> LIMIT = new DefaultRedisScript<>("""
            local n = redis.call('INCR', KEYS[1])
            if n == 1 then redis.call('EXPIRE', KEYS[1], 60) end
            if n <= tonumber(ARGV[1]) then return 0 end
            return math.max(1, math.ceil(redis.call('PTTL', KEYS[1]) / 1000))
            """, Long.class);

    private final StringRedisTemplate redis;
    private final int perMinute;
    private final TransactionTemplate snapshot;
    private final JdbcTemplate jdbc;
    private final Clock clock;

    MemberReadAccess(StringRedisTemplate redis, @Value("${iam.internal.members-per-minute:120}") int perMinute,
                     PlatformTransactionManager manager, JdbcTemplate jdbc, Clock clock) {
        Assert.isTrue(perMinute > 0, "Invalid member rate limit");
        this.redis = redis;
        this.perMinute = perMinute;
        this.jdbc = jdbc;
        this.clock = clock;
        snapshot = new TransactionTemplate(manager);
        snapshot.setReadOnly(true);
        snapshot.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    void limit(String service, String action) {
        try {
            Long retry = redis.execute(LIMIT, List.of("iam:limit:members:" + service + ":" + action),
                    Integer.toString(perMinute));
            if (retry == null) {
                throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            }
            if (retry > 0) {
                throw BusinessException.rateLimited(retry);
            }
        } catch (DataAccessException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    // 先授权再读取成员，共享同一 PostgreSQL 快照，避免两次读取间订阅变更。
    <T> T read(Scope scope, Supplier<T> query) {
        try {
            return snapshot.execute(tx -> {
                var now = OffsetDateTime.now(clock);
                boolean allowed = Boolean.TRUE.equals(jdbc.queryForObject("""
                        SELECT EXISTS (
                            SELECT FROM iam_tenant t JOIN iam_tenant_subscription s USING (tenant_id)
                            JOIN iam_product p ON p.id=s.product_id
                            WHERE t.tenant_id=? AND p.product_code=?
                              AND t.status='ACTIVE' AND p.status='ACTIVE' AND s.status='ACTIVE'
                              AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)
                              AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (?, ?)))
                        """, Boolean.class, scope.tenant(), scope.product(), now, now,
                        "iam:tenant:" + scope.tenant(), "iam:entitlement:" + scope.tenant() + ":" + scope.product()));
                if (!allowed) {
                    throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
                }
                return query.get();
            });
        } catch (DataAccessException | TransactionException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
