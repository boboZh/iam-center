package com.iam.infrastructure;

import java.util.Arrays;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

@Component
public class RedisRateLimiter {
    public record Limit(String key, int maximum) {
        public Limit {
            Assert.hasText(key, "Missing rate limit key");
            Assert.isTrue(maximum > 0, "Invalid rate limit");
        }
    }

    // Redis 脚本运行出错不会回滚。先检查所有维度，再计数，任一超限也要计入其余维度。
    private static final DefaultRedisScript<Long> COUNT = new DefaultRedisScript<>("""
            for _, key in ipairs(KEYS) do
                local value = redis.call('GET', key)
                if value and (#value > 18 or not string.match(value, '^[1-9]%d*$')
                        or redis.call('PTTL', key) < 0) then
                    return -1
                end
            end
            local retry = 0
            for i, key in ipairs(KEYS) do
                local count = redis.call('INCR', key)
                if count == 1 then redis.call('EXPIRE', key, ARGV[1]) end
                if count > tonumber(ARGV[i + 1]) then
                    retry = math.max(retry, 1, math.ceil(redis.call('PTTL', key) / 1000))
                end
            end
            return retry
            """, Long.class);

    private final StringRedisTemplate redis;

    public RedisRateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** 每个维度从首次请求起独立开窗。键仅使用可信内部标识或带密钥的摘要。 */
    public void check(int windowSeconds, Limit... limits) {
        Assert.isTrue(windowSeconds > 0 && limits.length > 0, "Invalid rate limit window or dimensions");
        var keys = Arrays.stream(limits).map(limit -> "iam:limit:" + limit.key()).toList();
        Object[] args = new Object[limits.length + 1];
        args[0] = Integer.toString(windowSeconds);
        for (int i = 0; i < limits.length; i++) {
            args[i + 1] = Integer.toString(limits[i].maximum());
        }
        try {
            Long retry = redis.execute(COUNT, keys, args);
            if (retry == null || retry < 0) {
                throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            }
            if (retry > 0) {
                throw BusinessException.rateLimited(retry);
            }
        } catch (DataAccessException failure) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
