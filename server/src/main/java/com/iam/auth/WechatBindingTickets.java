package com.iam.auth;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.auth.WechatRegistrations.Mapping;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
final class WechatBindingTickets {
    private static final Duration TTL = Duration.ofSeconds(300);
    // 现有 IAM ACL 未授予 GETDEL，在一个脚本内检查期限、取值并删除。
    private static final DefaultRedisScript<String> CONSUME = new DefaultRedisScript<>("""
            local ttl=redis.call('PTTL',KEYS[1])
            if ttl<=0 or ttl>300000 then return nil end
            local value=redis.call('GET',KEYS[1])
            redis.call('DEL',KEYS[1])
            return value
            """, String.class);
    private final SecureRandom random = new SecureRandom();
    private final StringRedisTemplate redis;
    private final ObjectMapper json;

    WechatBindingTickets(StringRedisTemplate redis, ObjectMapper json) {
        this.redis = redis;
        this.json = json;
    }

    record Context(Mapping mapping, String openid) {
        @Override public String toString() { return "WechatBinding[REDACTED]"; }
    }

    String issue(Context context) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String ticket = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        try {
            String value = json.writeValueAsString(context);
            if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(ticket), value, TTL))) throw unavailable();
            return ticket;
        } catch (JsonProcessingException invalid) {
            throw unavailable();
        }
    }

    Context consume(String ticket) {
        if (!ticket.matches("[A-Za-z0-9_-]{43}")) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        String encoded = redis.execute(CONSUME, List.of(key(ticket)));
        if (encoded == null) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        try {
            Context context = json.readValue(encoded, Context.class);
            if (context == null || context.mapping() == null || context.mapping().clientId() == null
                    || context.openid() == null || context.openid().isBlank()) throw unavailable();
            return context;
        } catch (JsonProcessingException invalid) {
            throw unavailable();
        }
    }

    private static String key(String ticket) {
        return "iam:wechat:binding:" + SessionDigest.hash(ticket);
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
