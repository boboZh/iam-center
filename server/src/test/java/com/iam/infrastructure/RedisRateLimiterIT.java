package com.iam.infrastructure;

import java.time.Duration;
import java.util.ArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.RedisRateLimiter.Limit;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RedisRateLimiterIT extends ContainerIntegrationTest {
    @Autowired RedisRateLimiter limiter;
    @Autowired StringRedisTemplate redis;

    @Test
    void countsEveryDimensionAndKeepsTheLongestBlockedWindow() {
        var first = new Limit("first", 1);
        var second = new Limit("second", 2);
        limiter.check(90, first, second);
        redis.expire("iam:limit:first", Duration.ofSeconds(20));
        assertThatThrownBy(() -> limiter.check(90, first, second))
                .isInstanceOf(BusinessException.class)
                .extracting("retryAfter").isIn(19L, 20L);
        assertThatThrownBy(() -> limiter.check(90, first, second))
                .isInstanceOf(BusinessException.class)
                .extracting("retryAfter").isIn(89L, 90L);
        assertThat(redis.opsForValue().get("iam:limit:second")).isEqualTo("3");
        redis.delete("iam:limit:first");
        limiter.check(90, first);
        assertThat(redis.getExpire("iam:limit:first")).isBetween(89L, 90L);
    }

    @Test
    void invalidCounterDoesNotPartiallyChargeAnotherDimension() {
        redis.opsForValue().set("iam:limit:broken", "1");
        assertThatThrownBy(() -> limiter.check(30, new Limit("other", 1), new Limit("broken", 2)))
                .isInstanceOf(BusinessException.class).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(redis.hasKey("iam:limit:other")).isFalse();
    }

    @Test
    void concurrentRequestsShareOneQuota() throws Exception {
        var results = new ArrayList<Future<Boolean>>();
        try (var pool = Executors.newFixedThreadPool(12)) {
            for (int i = 0; i < 40; i++) {
                results.add(pool.submit(() -> {
                    try {
                        limiter.check(60, new Limit("shared", 7));
                        return true;
                    } catch (BusinessException rejected) {
                        assertThat(rejected.code()).isEqualTo(ErrorCode.RATE_LIMITED);
                        return false;
                    }
                }));
            }
        }
        int allowed = 0;
        for (var result : results) {
            if (result.get()) {
                allowed++;
            }
        }
        assertThat(allowed).isEqualTo(7);
        assertThat(redis.opsForValue().get("iam:limit:shared")).isEqualTo("40");
    }
}
