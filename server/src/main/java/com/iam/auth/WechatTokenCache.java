package com.iam.auth;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.auth.WechatRegistrations.Mapping;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.WechatTokenSettings;
import com.iam.infrastructure.WechatSecrets;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
final class WechatTokenCache {
    private static final DefaultRedisScript<String> READ = new DefaultRedisScript<>("""
            local ttl = redis.call('PTTL', KEYS[1])
            if ttl == -1 then return nil end
            if ttl > 0 then return redis.call('GET', KEYS[1]) end
            return ''
            """, String.class);
    // 手机号核验失败后不立即取证。标记下一次冷启动是拒绝重取，已有冷却不能被覆盖。
    private static final DefaultRedisScript<Long> REJECT = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            redis.call('DEL', KEYS[1])
            redis.call('SET', KEYS[2], 'pending', 'NX', 'PX', 5000)
            return 1
            """, Long.class);
    // 读取后其他实例可能已完成刷新。比较原密文，避免排队请求依次重复取证。
    private static final DefaultRedisScript<Long> CLAIM = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1]) or ''
            if current ~= ARGV[1] or redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
            if ARGV[2] == 'reject' then
                redis.call('DEL', KEYS[1])
                if not redis.call('SET', KEYS[3], '1', 'NX', 'PX', 5000) then return -1 end
            elseif current == '' then
                local cooldown = redis.call('GET', KEYS[3])
                if cooldown == 'pending' then
                    redis.call('SET', KEYS[3], '1', 'PX', 5000)
                elseif cooldown then
                    return -1
                end
            end
            redis.call('SET', KEYS[2], ARGV[3], 'PX', ARGV[4])
            return 1
            """, Long.class);
    private static final DefaultRedisScript<Long> FINISH = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            if ARGV[2] ~= '' then redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3]) end
            redis.call('DEL', KEYS[1])
            return 1
            """, Long.class);

    private final StringRedisTemplate redis;
    private final WechatSecrets secrets;
    private final ObjectMapper json;
    private final Clock clock;
    private final Duration timeout;

    WechatTokenCache(StringRedisTemplate redis, WechatSecrets secrets, ObjectMapper json, Clock clock,
                     WechatTokenSettings settings) {
        this.redis = redis;
        this.secrets = secrets;
        this.json = json;
        this.clock = clock;
        this.timeout = settings.cacheTimeout();
    }

    record Snapshot(String encoded, WechatAccessTokens.Entry entry) {
        @Override public String toString() { return "Snapshot[REDACTED]"; }
    }

    static String key(Mapping mapping) {
        String scope = mapping.clientId() + ":" + mapping.productId() + ":"
                + mapping.credentialFingerprint() + ":" + mapping.appId();
        return "iam:wechat:token:{" + SessionDigest.hash(scope) + "}";
    }

    Snapshot read(String key) {
        String raw = execute(READ, List.of(key));
        if (raw == null) throw new CacheFailure();
        if (raw.isEmpty()) return new Snapshot("", null);
        try {
            var sealed = json.readValue(raw, WechatSecrets.Encrypted.class);
            if (sealed == null || sealed.ciphertext() == null) throw new CacheFailure();
            // 与登记密文使用不相交的认证上下文，缓存条目不能跨登记搬用。
            String clear = secrets.decrypt("stable-token", key, sealed);
            return new Snapshot(raw, json.readValue(clear, WechatAccessTokens.Entry.class));
        } catch (JsonProcessingException | IllegalArgumentException | BusinessException failure) {
            throw new CacheFailure();
        }
    }

    void reject(String key, UUID version) {
        Snapshot snapshot = read(key);
        if (snapshot.entry() == null || !version.equals(snapshot.entry().version())) return;
        // 从核对版本到实际删除之间可能已有其他实例写回，脚本再次比较原密文。
        execute(REJECT, List.of(key, key + ":cooldown"), snapshot.encoded());
    }

    boolean claim(String key, Snapshot previous, boolean rejected, UUID owner, Duration lease) {
        Long result = execute(CLAIM, List.of(key, key + ":lease", key + ":cooldown"),
                previous.encoded(), rejected ? "reject" : "refresh", owner.toString(), Long.toString(lease.toMillis()));
        if (result == null || result < 0) throw unavailable();
        return result == 1;
    }

    boolean publish(String key, UUID owner, WechatAccessTokens.Entry entry) {
        try {
            var sealed = secrets.encrypt("stable-token", key, json.writeValueAsString(entry));
            String encoded = json.writeValueAsString(sealed);
            long ttl = Duration.between(clock.instant(), entry.token().expiresAt()).toMillis();
            if (ttl < 1000) throw unavailable();
            return finish(key, owner, encoded, ttl);
        } catch (JsonProcessingException failure) {
            throw new CacheFailure();
        }
    }

    void release(String key, UUID owner) {
        finish(key, owner, "", 0);
    }

    private boolean finish(String key, UUID owner, String encoded, long ttl) {
        return Long.valueOf(1).equals(execute(FINISH, List.of(key + ":lease", key),
                owner.toString(), encoded, Long.toString(ttl)));
    }

    static final class CacheFailure extends RuntimeException {}

    // 只限制凭据缓存的等待时间，不能改动票据、限流和授权状态使用的全局 Redis 超时。
    private <T> T execute(DefaultRedisScript<T> script, List<String> keys, String... args) {
        var command = new FutureTask<>(() -> redis.execute(script, keys, (Object[]) args));
        Thread.startVirtualThread(command);
        try {
            return command.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw unavailable();
        } catch (TimeoutException | ExecutionException failure) {
            throw new CacheFailure();
        } finally {
            command.cancel(true);
        }
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
