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

    // PG 快照给出当前键的完整字段集合。缺字段和额外字段均不能作为更新依据。
    private static final String SAME_FIELDS = """
            local function sameFields(current, snapshot)
                if current.membershipId ~= snapshot.membershipId then return false end
                for name in pairs(current) do
                    if snapshot[name] == nil then return false end
                end
                for name in pairs(snapshot) do
                    if current[name] == nil then return false end
                end
                return true
            end
            """;

    private static final DefaultRedisScript<Long> SAFE_SET_SESSION = new DefaultRedisScript<>(SAME_FIELDS + """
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
                    local ok, current = pcall(cjson.decode, value)
                    if not ok or type(current) ~= 'table' then
                        if ARGV[3] ~= 'lookup' then return redis.error_reply('Invalid session state') end
                    elseif current.status == 'REVOKED' or current.status == 'BLOCKED' then
                        return 0
                    elseif type(current.idleExpiresAt) ~= 'number' then
                        if ARGV[3] ~= 'lookup' then return redis.error_reply('Invalid session expiry') end
                    elseif current.idleExpiresAt > incoming.idleExpiresAt then
                        -- 同一 sid 的绝对截止不变，只有合法的整秒续期才可能比快照新。
                        local renewed = current.status == 'ACTIVE'
                            and current.absoluteExpiresAt == incoming.absoluteExpiresAt
                            and current.idleExpiresAt <= incoming.absoluteExpiresAt
                            and current.idleExpiresAt % 1 == 0
                            and sameFields(current, incoming)
                        if ARGV[3] ~= 'lookup' or renewed then return 0 end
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
                if type(state)=='table' and state.status == 'BLOCKED' and state.operationId ~= ARGV[1] then return 0 end
            end
            redis.call('DEL', KEYS[2], KEYS[3])
            redis.call('SET', KEYS[1], cjson.encode({status='BLOCKED', operationId=ARGV[1]}))
            return 1
            """, Long.class);

    private static final DefaultRedisScript<Long> RELEASE_GUARD = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1])
            if not current then return 0 end
            local state = cjson.decode(current)
            if type(state)~='table' or state.status ~= 'BLOCKED' or state.operationId ~= ARGV[1] then return 0 end
            redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
            redis.call('DEL', KEYS[2], KEYS[3])
            return 1
            """, Long.class);

    // 仅在锁内确认创建回滚后使用。独立于 JSON 快照，绝不写入状态键。
    public static final String ABSENT_BEFORE_AND_AFTER = "ABSENT_BEFORE_AND_AFTER";

    private static final DefaultRedisScript<Long> RECOVER = new DefaultRedisScript<>(SAME_FIELDS + """
            local function validVersionedState(state)
                local v = state.version
                if v < 1 or v > 9007199254740991 or v % 1 ~= 0 then return false end
                if state.status == 'REMOVED' then return string.find(KEYS[1], '^iam:membership:') ~= nil end
                if state.status ~= 'ACTIVE' and state.status ~= 'DISABLED' then return false end
                if string.find(KEYS[1], '^iam:entitlement:') then
                    local function seconds(t)
                        return type(t) == 'number' and t >= 0 and t <= 253402300799 and t % 1 == 0
                    end
                    return seconds(state.startsAt) and (state.expiresAt == cjson.null or
                        (seconds(state.expiresAt) and state.expiresAt > state.startsAt))
                end
                return true
            end
            if redis.call('GET', KEYS[3]) ~= ARGV[1] then return 0 end
            local current = redis.call('GET', KEYS[1])
            if current then
                local ok, state = pcall(cjson.decode, current)
                if ok and type(state)=='number' and (string.find(KEYS[1],'^iam:org:authz:') or
                        string.find(KEYS[1],'^iam:authz:')) then
                    if ARGV[5]=='absent' or state>tonumber(ARGV[3]) then return 0 end
                elseif not ok or type(state) ~= 'table' then
                    if ARGV[5] ~= 'lookup' then return redis.error_reply('Invalid authorization state') end
                elseif state.status == 'BLOCKED' then
                    if ARGV[2] == '' or state.operationId ~= ARGV[2] then return 0 end
                elseif ARGV[5] == 'absent' or state.status == 'REVOKED' then
                    return 0
                elseif type(state.version) ~= 'number' then
                    if ARGV[5] ~= 'lookup' then return 0 end
                else
                    local incoming = cjson.decode(ARGV[3])
                    if state.version > incoming.version and (ARGV[5] ~= 'lookup' or
                        (sameFields(state, incoming) and validVersionedState(state))) then
                        return 0
                    end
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

    private static final DefaultRedisScript<Long> MARK_READS = new DefaultRedisScript<>("""
            for _, key in ipairs(KEYS) do
                redis.call('SET',key,ARGV[1],'EX',ARGV[2])
            end
            return 1
            """, Long.class);

    /** 在 PG 快照之前批量登记普通读标记，不能顶掉运维恢复许可。 */
    public String beginLookup(List<String> names) {
        AuthStateTransactions.requireOutsideTransaction();
        String marker = UUID.randomUUID().toString();
        var reads = names.stream().map(name -> "iam:pending-read:" + name).toList();
        redis.execute(MARK_READS, reads, marker, Long.toString(READ_TTL.toSeconds()));
        return marker;
    }

    public void recoverLookup(String key, String snapshot, String marker) {
        AuthStateTransactions.requireOutsideTransaction();
        var keys = stateKeys(key);
        // 仅带读标记的回源能用同一 PG 快照修复损坏值。保留可识别的保护、撤销和更新版本。
        if (key.startsWith("iam:session:state:")) {
            redis.execute(SAFE_SET_SESSION, keys.subList(0, 2), snapshot, marker, "lookup");
        } else {
            // RECOVER 要求第三个 key 持有本次许可，空 owner 永远不能解除 BLOCKED。
            redis.execute(RECOVER, List.of(key, keys.get(2), keys.get(1)), marker, "", snapshot,
                    Long.toString(STATE_TTL.toSeconds()), "lookup");
        }
    }

    /** 单条 DEL 同时废弃在途回填许可。两键都已不存在也算完成。 */
    public boolean clearRetiredSession(UUID sessionId) {
        AuthStateTransactions.requireOutsideTransaction();
        String key = "iam:session:state:" + sessionId;
        return redis.delete(List.of(key, "iam:pending-read:" + key)) != null;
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
    private static final DefaultRedisScript<Long> DIRECTORY = new DefaultRedisScript<>("""
            local previous=tonumber(redis.call('GET',KEYS[1]) or '0')
            if previous and previous>=tonumber(ARGV[1]) then return 0 end
            redis.call('SET',KEYS[1],ARGV[1],'EX',ARGV[2])
            return 1
            """, Long.class);

    public void directory(UUID tenant, long version) {
        AuthStateTransactions.requireOutsideTransaction();
        redis.execute(DIRECTORY, List.of("iam:org:dir:" + tenant), Long.toString(version), Long.toString(STATE_TTL.toSeconds()));
    }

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
