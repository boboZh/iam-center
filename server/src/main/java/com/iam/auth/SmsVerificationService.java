package com.iam.auth;

import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Service;

@Service
final class SmsVerificationService {
    private static final Logger log = LoggerFactory.getLogger(SmsVerificationService.class);

    // 超时、重发或其他实例先完成时，迟到的结果不能覆盖新码。
    private static final DefaultRedisScript<Long> ACTIVATE = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] or redis.call('PTTL', KEYS[1]) <= 0 then return 0 end
            redis.call('SET', KEYS[1], ARGV[2] .. ':0', 'KEEPTTL')
            return 1
            """, Long.class);

    private static final DefaultRedisScript<Long> CONSUME = new DefaultRedisScript<>("""
            local state = redis.call('GET', KEYS[1])
            if not state then return 0 end
            local ttl = redis.call('PTTL', KEYS[1])
            if ttl < 0 or ttl > tonumber(ARGV[3]) * 1000 then return -1 end
            if ttl == 0 or string.sub(state, 65, 67) == ':p:' then return 0 end
            local digest, errors = string.match(state, '^([a-f0-9]+):(%d+)$')
            if not digest or #digest ~= 64 or #errors > 10 then return -1 end
            local count, maximum = tonumber(errors), tonumber(ARGV[2])
            if count >= maximum then
                redis.call('DEL', KEYS[1])
                return 0
            end
            if digest == ARGV[1] then
                redis.call('DEL', KEYS[1])
                return 1
            end
            if count + 1 >= maximum then
                redis.call('DEL', KEYS[1])
                return 2
            else
                redis.call('SET', KEYS[1], digest .. ':' .. (count + 1), 'KEEPTTL')
            end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final ConfigurableEnvironment environment;
    private final SmsProperties properties;
    private final ObjectProvider<SmsGateway> gateways;
    private final SmsRateLimiter limiter;
    private final SecurityAudit audit;
    private final SecureRandom random = new SecureRandom();

    SmsVerificationService(StringRedisTemplate redis, ConfigurableEnvironment environment,
                           SmsProperties properties, ObjectProvider<SmsGateway> gateways,
                           SmsRateLimiter limiter, SecurityAudit audit) {
        this.redis = redis;
        this.environment = environment;
        this.properties = properties;
        this.gateways = gateways;
        this.limiter = limiter;
        this.audit = audit;
    }

    void send(SmsContext context) {
        audit.execute(null, null, "SMS_SEND", context.purpose().name(), () -> {
            dispatch(context);
            return null;
        });
    }

    private void dispatch(SmsContext context) {
        SmsGateway gateway = gateways.getIfAvailable();
        if (gateway == null) throw unavailable("gateway_missing");
        String key = key(context);
        for (int attempt = 0; attempt < 3; attempt++) {
            String code = String.format(Locale.ROOT, "%06d", random.nextInt(1_000_000));
            String digest = digest(key, code);
            String pending = digest + ":p:" + UUID.randomUUID();
            if (!limiter.reserve(context.phone(), key, digest, pending)) continue;
            try {
                gateway.send(context.phone(), context.purpose(), code);
            } catch (RuntimeException gatewayFailure) {
                // 未确认的待发送状态由原 TTL 清除，绝不向外传播上游原文。
                throw unavailable("gateway_send");
            }
            if (execute(ACTIVATE, key, pending, digest) != 1) throw unavailable("activation_conflict");
            return;
        }
        throw unavailable("reservation_exhausted");
    }

    void consume(SmsContext context, String code) {
        audit.execute(null, null, "SMS_VERIFY", context.purpose().name(), () -> {
            verifyOnce(context, code);
            return null;
        });
    }

    private void verifyOnce(SmsContext context, String code) {
        if (gateways.getIfAvailable() == null) throw unavailable("gateway_missing");
        String key = key(context);
        String candidate = code != null && code.matches("[0-9]{6}") ? digest(key, code) : "";
        long result = execute(CONSUME, key, candidate, Integer.toString(properties.maxErrors()),
                Integer.toString(properties.ttlSeconds()));
        if (result == 2) log.warn("SMS_VERIFY error limit reached for {}", context.purpose());
        if (result != 1) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
    }

    private String key(SmsContext context) {
        String binding = context.purpose() + ":" + context.phone() + ":" + context.flowHash()
                + ":" + context.invitationId();
        return "iam:sms:code:" + AuthDigest.hmac(environment, "iam:sms:context:" + binding);
    }

    private String digest(String key, String code) {
        return AuthDigest.hmac(environment, "iam:sms:code:" + key + ":" + code);
    }

    private long execute(DefaultRedisScript<Long> script, String key, String... args) {
        Long result;
        try {
            result = redis.execute(script, List.of(key), (Object[]) args);
        } catch (RuntimeException redisFailure) {
            throw unavailable("redis_execution");
        }
        if (result == null || result < 0) throw unavailable("redis_result");
        return result;
    }

    private static BusinessException unavailable(String stage) {
        log.warn("SMS verification dependency unavailable stage={}", stage);
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
