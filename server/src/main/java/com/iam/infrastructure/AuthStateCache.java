package com.iam.infrastructure;

import java.time.Duration;
import java.util.ArrayList;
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
            if not redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', ARGV[3]) then return 0 end
            redis.call('DEL', KEYS[3])
            return 1
            """, Long.class);

    private static final DefaultRedisScript<Long> BLOCK = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[4]) ~= ARGV[1] then return 0 end
            local current = redis.call('GET', KEYS[1])
            if current then
                local state = cjson.decode(current)
                if state.status == 'BLOCKED' and state.operationId ~= ARGV[1] then return 0 end
            end
            redis.call('DEL', KEYS[2], KEYS[3])
            redis.call('SET', KEYS[1], cjson.encode({status='BLOCKED', operationId=ARGV[1]}))
            return 1
            """, Long.class);

    private static final DefaultRedisScript<Long> RELEASE_GUARD = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1])
            if not current then return 0 end
            local state = cjson.decode(current)
            if state.status ~= 'BLOCKED' or state.operationId ~= ARGV[1] then return 0 end
            redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
            redis.call('DEL', KEYS[2], KEYS[3])
            return 1
            """, Long.class);

    // 仅在锁内确认创建回滚后使用。独立于 JSON 快照，绝不写入状态键。
    public static final String ABSENT_BEFORE_AND_AFTER = "ABSENT_BEFORE_AND_AFTER";

    private static final DefaultRedisScript<Long> RECOVER = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[3]) ~= ARGV[1] then return 0 end
            local current = redis.call('GET', KEYS[1])
            if current then
                local state = cjson.decode(current)
                if state.status == 'BLOCKED' then
                    if ARGV[2] == '' or state.operationId ~= ARGV[2] then return 0 end
                elseif ARGV[5] == 'absent' or not state.version or state.version > cjson.decode(ARGV[3]).version then
                    return 0
                end
            end
            redis.call('DEL', KEYS[2], KEYS[3])
            if ARGV[2] ~= '' then redis.call('DEL', KEYS[4]) end
            if ARGV[5] == 'absent' then
                redis.call('DEL', KEYS[1])
            else
                redis.call('SET', KEYS[1], ARGV[3], 'EX', ARGV[4])
            end
            return 1
            """, Long.class);

    private final StringRedisTemplate redis;

    public AuthStateCache(StringRedisTemplate redis) {
        this.redis = redis;
    }

    // guard 存在时普通回填会读空，登记回填不能使正在进行的恢复失效。
    private static List<String> stateKeys(String key) {
        return List.of(key, "iam:pending-read:" + key, "iam:pending-recovery:" + key);
    }

    private String beginRead(String markerKey) {
        AuthStateTransactions.requireOutsideTransaction();
        String marker = UUID.randomUUID().toString();
        redis.opsForValue().set(markerKey, marker, READ_TTL);
        return marker;
    }

    public boolean publishSession(UUID sessionId, Supplier<String> readSnapshot) {
        String key = "iam:session:state:" + sessionId;
        var keys = List.of(key, "iam:pending-read:" + key);
        String marker = beginRead(keys.get(1));
        return Long.valueOf(1).equals(redis.execute(SAFE_SET_SESSION, keys, readSnapshot.get(), marker));
    }

    public boolean fillMissing(AuthStateKey key, Supplier<Optional<String>> readSnapshot) {
        var keys = stateKeys(key.value());
        String marker = beginRead(keys.get(1));
        return readSnapshot.get().map(snapshot -> Long.valueOf(1).equals(redis.execute(
                FILL_MISSING, keys, snapshot, marker, Long.toString(STATE_TTL.toSeconds()))))
                .orElse(false);
    }

    private static List<String> guardKeys(String key, UUID operation) {
        var keys = new ArrayList<>(stateKeys(key));
        keys.add("iam:pending-block:" + operation);
        return keys;
    }

    // 先登记再查库。恢复时原子撤销整个操作的写入许可，阻止暂停中的旧请求重新保护。
    public void prepareBlock(UUID operation) {
        AuthStateTransactions.requireOutsideTransaction();
        redis.opsForValue().set("iam:pending-block:" + operation, operation.toString(), Duration.ofMinutes(5));
    }

    public boolean recover(AuthStateKey key, UUID operation, Supplier<String> claimAndRead) {
        return recoverState(operation.toString(), guardKeys(key.value(), operation), claimAndRead);
    }

    /** 无 guard 的补偿只允许更新普通状态，不能释放任何 BLOCKED 或撤销写入许可。 */
    public boolean republish(AuthStateKey key, Supplier<String> readSnapshot) {
        return recoverState("", stateKeys(key.value()), readSnapshot);
    }

    private boolean recoverState(String owner, List<String> keys, Supplier<String> claimAndRead) {
        String marker = beginRead(keys.get(2));
        String snapshot = claimAndRead.get();
        return Long.valueOf(1).equals(redis.execute(RECOVER, keys, marker, owner,
                snapshot, Long.toString(STATE_TTL.toSeconds()),
                ABSENT_BEFORE_AND_AFTER.equals(snapshot) ? "absent" : "publish"));
    }

    public boolean block(String key, UUID operation) {
        AuthStateTransactions.requireOutsideTransaction();
        return Long.valueOf(1).equals(redis.execute(BLOCK, guardKeys(key, operation), operation.toString()));
    }

    public boolean release(String key, UUID operation, String snapshot) {
        AuthStateTransactions.requireOutsideTransaction();
        return Long.valueOf(1).equals(redis.execute(RELEASE_GUARD, stateKeys(key),
                operation.toString(), snapshot, Long.toString(STATE_TTL.toSeconds())));
    }
}
