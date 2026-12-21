package com.iam.infrastructure;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
public class AuthStateCache {
    private static final Duration STATE_TTL = Duration.ofDays(7);

    // 仅允许在本次读库之前登记的标记仍有效时写入。清库、并发保护或新发布都会使旧读失效。
    private static final Duration READ_TTL = Duration.ofSeconds(30);

    private static final DefaultRedisScript<Long> SAFE_SET_SESSION = new DefaultRedisScript<>("""
            local incoming = cjson.decode(ARGV[1])
            local deadline = incoming.absoluteExpiresAt
            if incoming.status == 'REVOKED' then
                redis.call('DEL', KEYS[2])
            else
                if redis.call('GET', KEYS[2]) ~= ARGV[2] then return 0 end
                redis.call('DEL', KEYS[2])
                deadline = deadline + 3600
                local value = redis.call('GET', KEYS[1])
                if value then
                    local current = cjson.decode(value)
                    if current.status == 'REVOKED' or current.idleExpiresAt > incoming.idleExpiresAt then
                        return 0
                    end
                end
            end
            if deadline <= 0 then
                redis.call('DEL', KEYS[1])
            else
                -- EXAT 已过期时 Redis 会直接删除。LT 仅在剩余时间超过一小时时缩短期限。
                redis.call('SET', KEYS[1], ARGV[1], 'EXAT', deadline)
                if incoming.status == 'REVOKED' then
                    redis.call('EXPIRE', KEYS[1], 3600, 'LT')
                end
            end
            return 1
            """, Long.class);

    private static final DefaultRedisScript<Long> FILL_MISSING = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[2]) ~= ARGV[2] then return 0 end
            redis.call('DEL', KEYS[2])
            if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', ARGV[3]) then return 1 end
            return 0
            """, Long.class);

    private static final DefaultRedisScript<Long> BLOCK = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1])
            if current then
                local state = cjson.decode(current)
                if state.status == 'BLOCKED' and state.operationId ~= ARGV[1] then return 0 end
            end
            redis.call('DEL', KEYS[2])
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

    private static List<String> publicationKeys(String key) {
        return List.of(key, "iam:pending-read:" + key);
    }

    private String beginRead(List<String> keys) {
        AuthStateTransactions.requireOutsideTransaction();
        String marker = UUID.randomUUID().toString();
        redis.opsForValue().set(keys.get(1), marker, READ_TTL);
        return marker;
    }

    public boolean publishSession(UUID sessionId, Supplier<String> readSnapshot) {
        var keys = publicationKeys("iam:session:state:" + sessionId);
        String marker = beginRead(keys);
        return Long.valueOf(1).equals(redis.execute(SAFE_SET_SESSION, keys, readSnapshot.get(), marker));
    }

    public boolean fillMissing(AuthStateKey key, Supplier<Optional<String>> readSnapshot) {
        var keys = publicationKeys(key.value());
        String marker = beginRead(keys);
        return readSnapshot.get().map(snapshot -> Long.valueOf(1).equals(redis.execute(
                FILL_MISSING, keys, snapshot, marker, Long.toString(STATE_TTL.toSeconds()))))
                .orElse(false);
    }

    public boolean block(String key, UUID operation) {
        AuthStateTransactions.requireOutsideTransaction();
        return Long.valueOf(1).equals(redis.execute(BLOCK, publicationKeys(key), operation.toString()));
    }

    public boolean release(String key, UUID operation, String snapshot) {
        AuthStateTransactions.requireOutsideTransaction();
        return Long.valueOf(1).equals(redis.execute(RELEASE_GUARD, List.of(key),
                operation.toString(), snapshot, Long.toString(STATE_TTL.toSeconds())));
    }
}
