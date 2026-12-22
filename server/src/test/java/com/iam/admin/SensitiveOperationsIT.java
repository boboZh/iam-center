package com.iam.admin;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.GlobalExceptionHandler;
import com.iam.infrastructure.RedisRateLimiter;
import com.iam.infrastructure.RedisRateLimiter.Limit;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.iam.common.LogSanitizer.SensitiveAction.*;
import static org.assertj.core.api.Assertions.*;

@ExtendWith(OutputCaptureExtension.class)
class SensitiveOperationsIT extends ContainerIntegrationTest {
    @Autowired RedisRateLimiter limiter;
    @Autowired StringRedisTemplate redis;
    @Autowired SensitiveOperations.Settings settings;
    @Autowired SecurityAudit audit;
    @Autowired JdbcTemplate jdbc;
    final AdjustableClock clock = new AdjustableClock(Instant.parse("2026-01-01T00:00:00Z"));
    final UUID actor = UUID.randomUUID();

    private SensitiveOperations operations(MockHttpServletRequest request) {
        return new SensitiveOperations(limiter, redis, clock, request, settings);
    }

    @Test
    void rollingWindowCountsDistinctTargetsAndMergesBySubjectAndAction(CapturedOutput output) {
        var request = new MockHttpServletRequest();
        var operations = operations(request);
        var first = UUID.randomUUID();
        var second = UUID.randomUUID();
        operations.success(ACCOUNT_RESET_PASSWORD, actor, first, 2, 60);
        clock.advance(Duration.ofSeconds(60));
        operations.success(ACCOUNT_RESET_PASSWORD, actor, second, 2, 60);
        operations.success(ACCOUNT_RESET_PASSWORD, actor, second, 2, 60);
        assertThat(output.getAll()).doesNotContain("rule=SUCCESS_THRESHOLD");
        operations.success(ACCOUNT_RESET_PASSWORD, actor, first, 2, 60);
        operations.success(ACCOUNT_RESET_PASSWORD, actor, UUID.randomUUID(), 2, 60);
        assertThat(output.getAll()).containsOnlyOnce("action=ACCOUNT_RESET_PASSWORD rule=SUCCESS_THRESHOLD")
                .contains("threshold=2 windowSeconds=60 request_id=" + GlobalExceptionHandler.requestId(request))
                .doesNotContain(actor.toString(), first.toString(), second.toString());
        String key = "iam:alert:ACCOUNT_RESET_PASSWORD:" + actor + ":SUCCESS_THRESHOLD";
        assertThat(redis.getExpire(key)).isBetween(59L, 60L);
        assertThat(redis.getExpire(key + ":sent")).isBetween(599L, 600L);
        operations.success(MEMBER_REMOVE, actor, first, 1, 60);
        operations.success(ACCOUNT_RESET_PASSWORD, UUID.randomUUID(), first, 1, 60);
        assertThat(output.getAll()).contains("action=MEMBER_REMOVE", "threshold=1 windowSeconds=60");
        redis.delete(key + ":sent");
        operations.success(ACCOUNT_RESET_PASSWORD, actor, first, 2, 60);
        assertThat(output.getAll().split("rule=SUCCESS_THRESHOLD").length - 1).isEqualTo(4);
    }

    @Test
    void delayedDisableCannotMoveTheSameTenantsLatestEventBackwards() {
        var operations = operations(new MockHttpServletRequest());
        UUID tenant = UUID.randomUUID();
        clock.advance(Duration.ofMillis(20));
        operations.subscriptionDisabled(actor, tenant);
        // 同租户另一个产品更早停用，但其事件后到达 Redis。
        clock.advance(Duration.ofMillis(-20));
        operations.subscriptionDisabled(actor, tenant);
        clock.advance(Duration.ofSeconds(100));
        operations.subscriptionDisabled(actor, UUID.randomUUID());
        String sent = "iam:alert:SUBSCRIPTION_DISABLE:" + actor + ":SUCCESS_THRESHOLD:sent";
        assertThat(redis.hasKey(sent)).isFalse();
        clock.advance(Duration.ofSeconds(500).plusMillis(10));
        operations.subscriptionDisabled(actor, UUID.randomUUID());
        assertThat(redis.hasKey(sent)).isTrue();
    }

    @Test
    void delayedEventsCannotReopenAnExpiredWindowOrEvictNewerTargets() {
        var operations = operations(new MockHttpServletRequest());
        String sent = "iam:alert:SUBSCRIPTION_DISABLE:" + actor + ":SUCCESS_THRESHOLD:sent";
        UUID tenant = UUID.randomUUID();
        operations.subscriptionDisabled(actor, UUID.randomUUID());
        operations.subscriptionDisabled(actor, tenant);
        clock.advance(Duration.ofSeconds(-600));
        operations.subscriptionDisabled(actor, UUID.randomUUID());
        assertThat(redis.hasKey(sent)).isFalse();
        clock.advance(Duration.ofSeconds(600));
        operations.subscriptionDisabled(actor, UUID.randomUUID());
        assertThat(redis.hasKey(sent)).isTrue();
        clock.advance(Duration.ofSeconds(-1));
        operations.subscriptionDisabled(actor, UUID.randomUUID());
        redis.delete(sent);
        clock.advance(Duration.ofSeconds(600));
        operations.subscriptionDisabled(actor, tenant);
        assertThat(redis.hasKey(sent)).isTrue();
    }

    @Test
    void repeatedRejectionsKeepOneAuditPerRequestAndOneSafeAlert(CapturedOutput output) {
        var limit = new Limit("test:" + actor, 1);
        limiter.check(60, limit);
        for (int i = 1; i <= 4; i++) {
            var request = new MockHttpServletRequest();
            request.addHeader("User-Agent", "secret-value");
            var operations = operations(request);
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
            try {
                assertThatThrownBy(() -> audit.execute(actor, null, ACCOUNT_RESET_PASSWORD.name(), "iam_account", () -> {
                    operations.check(ACCOUNT_RESET_PASSWORD, actor, 60, limit);
                    return null;
                })).isInstanceOf(BusinessException.class).hasMessage("RATE_LIMITED");
            } finally {
                RequestContextHolder.resetRequestAttributes();
            }
            var id = GlobalExceptionHandler.requestId(request);
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM iam_audit_log WHERE request_id=? AND actor_id=? AND result='FAILURE'
                        AND summary='RATE_LIMITED' AND device_info='OTHER'
                    """, Integer.class, id.toString(), actor)).isOne();
            if (i < 3) {
                assertThat(output.getAll()).doesNotContain("rule=REPEATED_429");
            } else if (i == 3) {
                assertThat(output.getAll()).contains("rule=REPEATED_429 threshold=3 windowSeconds=300 request_id=" + id);
            }
        }
        assertThat(output.getAll()).containsOnlyOnce("rule=REPEATED_429")
                .doesNotContain(actor.toString(), "secret-value");
    }

    @Test
    void badAlertDataCannotChangeAnOutcome() {
        var operations = operations(new MockHttpServletRequest());
        String key = "iam:alert:MEMBER_REMOVE:" + actor + ":";
        redis.opsForValue().set(key + "SUCCESS_THRESHOLD", "broken");
        redis.opsForValue().set(key + "REPEATED_429", "broken");
        operations.success(MEMBER_REMOVE, actor, UUID.randomUUID(), 2, 60);
        var limit = new Limit("test:" + actor, 1);
        operations.check(MEMBER_REMOVE, actor, 60, limit);
        assertThatThrownBy(() -> operations.check(MEMBER_REMOVE, actor, 60, limit))
                .isInstanceOf(BusinessException.class).hasMessage("RATE_LIMITED");
    }
}
