package com.iam.tenant;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.RedisRateLimiter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

@Component
@EnableConfigurationProperties(MemberReadAccess.VerifyLimits.class)
class MemberReadAccess {
    static final String VERIFY = "MEMBERSHIP_VERIFY";

    @ConfigurationProperties("iam.internal.verify")
    record VerifyLimits(Map<String, Integer> perMinute) {
        VerifyLimits {
            perMinute = perMinute == null ? Map.of() : Map.copyOf(perMinute);
            perMinute.values().forEach(value -> Assert.isTrue(value > 0, "Invalid verification rate limit"));
        }
    }
    private final VerifyLimits limits;
    record Scope(UUID tenant, String product) {}
    private record Subscription(boolean allowed, boolean guarded) {}

    private final RedisRateLimiter limiter;
    private final int perMinute;
    private final TransactionTemplate snapshot;
    private final JdbcTemplate jdbc;
    private final Clock clock;

    MemberReadAccess(RedisRateLimiter limiter, @Value("${iam.internal.members-per-minute:120}") int perMinute,
                     PlatformTransactionManager manager, JdbcTemplate jdbc, Clock clock, VerifyLimits limits) {
        this.limits = limits;
        Assert.isTrue(perMinute > 0, "Invalid member rate limit");
        this.limiter = limiter;
        this.perMinute = perMinute;
        this.jdbc = jdbc;
        this.clock = clock;
        snapshot = new TransactionTemplate(manager);
        snapshot.setReadOnly(true);
        snapshot.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    void limit(String service, String action) {
        if (VERIFY.equals(action)) {
            // 未分配容量时只关闭核验，不能借用目录或回源额度。
            Integer capacity = limits.perMinute().get(service);
            if (capacity == null) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            limiter.check(60, new RedisRateLimiter.Limit("verify:" + service, capacity));
            return;
        }
        limiter.check(60, new RedisRateLimiter.Limit("members:" + service + ":" + action, perMinute));
    }

    <T> T read(Scope scope, Supplier<T> query) {
        return read(scope, ErrorCode.PRODUCT_NOT_SUBSCRIBED, query);
    }

    // 资格核验需要区分状态保护与订阅无效，已有接口保持原有错误码。
    <T> T readEligibility(Scope scope, Supplier<T> query) {
        return read(scope, ErrorCode.AUTH_STATE_UNAVAILABLE, query);
    }

    // 先授权再读取成员，共享同一 PostgreSQL 快照，避免两次读取间订阅变更。
    private <T> T read(Scope scope, ErrorCode guardedError, Supplier<T> query) {
        try {
            return snapshot.execute(tx -> {
                var now = OffsetDateTime.now(clock);
                var subscription = jdbc.queryForObject("""
                        SELECT EXISTS (
                            SELECT FROM iam_tenant t JOIN iam_tenant_subscription s USING (tenant_id)
                            JOIN iam_product p ON p.id=s.product_id
                            WHERE t.tenant_id=? AND p.product_code=?
                              AND t.status='ACTIVE' AND p.status='ACTIVE' AND s.status='ACTIVE'
                              AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)),
                            EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (?, ?))
                        """, (row, i) -> new Subscription(row.getBoolean(1), row.getBoolean(2)),
                        scope.tenant(), scope.product(), now, now,
                        "iam:tenant:" + scope.tenant(), "iam:entitlement:" + scope.tenant() + ":" + scope.product());
                if (subscription.guarded()) {
                    throw new BusinessException(guardedError);
                }
                if (!subscription.allowed()) {
                    throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
                }
                return query.get();
            });
        } catch (DataAccessException | TransactionException ex) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
