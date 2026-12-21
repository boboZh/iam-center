package com.iam.infrastructure;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
public class AuthStateCache {
    private static final DefaultRedisScript<Long> BLOCK = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1])
            if current then
                local state = cjson.decode(current)
                if state.status == 'BLOCKED' and state.operationId ~= ARGV[1] then return 0 end
            end
            redis.call('SET', KEYS[1], cjson.encode({status='BLOCKED', operationId=ARGV[1]}))
            return 1
            """, Long.class);

    private static final DefaultRedisScript<Long> RELEASE_GUARD = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1])
            if not current then return 0 end
            local state = cjson.decode(current)
            if state.status ~= 'BLOCKED' or state.operationId ~= ARGV[1] then return 0 end
            redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
            return 1
            """, Long.class);

    private final StringRedisTemplate redis;

    public AuthStateCache(StringRedisTemplate redis) {
        this.redis = redis;
    }

    public boolean block(String key, UUID operation) {
        AuthStateTransactions.requireOutsideTransaction();
        return Long.valueOf(1).equals(redis.execute(BLOCK, List.of(key), operation.toString()));
    }

    public boolean release(String key, UUID operation, String snapshot) {
        AuthStateTransactions.requireOutsideTransaction();
        return Long.valueOf(1).equals(redis.execute(RELEASE_GUARD, List.of(key),
                operation.toString(), snapshot, Long.toString(Duration.ofDays(7).toSeconds())));
    }
}
