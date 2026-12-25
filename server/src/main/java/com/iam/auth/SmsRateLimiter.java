package com.iam.auth;

import java.util.List;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer.SensitiveAction;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

/** 不同窗口的发送额度和待发送状态一起预占。拒绝请求不扣其他额度，也不废止已发码。 */
@Component
final class SmsRateLimiter {
    private static final Logger log = LoggerFactory.getLogger(SmsRateLimiter.class);
    private static final String PREFIX = "iam:limit:sms:";
    // KEYS[1] 是验证码键。其后每个计数器对应一组上限和窗口秒数。
    private static final DefaultRedisScript<Long> RESERVE = new DefaultRedisScript<>("""
            local previous = redis.call('GET', KEYS[1])
            local retry = 0
            for i = 2, #KEYS do
                local value = redis.call('GET', KEYS[i])
                if value then
                    local ttl = redis.call('PTTL', KEYS[i])
                    if #value > 10 or not string.match(value, '^[1-9]%d*$') or ttl < 0
                            or ttl > tonumber(ARGV[i*2+1]) * 1000 then return -1 end
                    if tonumber(value) >= tonumber(ARGV[i*2]) then
                        retry = math.max(retry, 1, math.ceil(ttl / 1000))
                    end
                end
            end
            if retry > 0 then return retry end
            if previous and string.sub(previous, 1, 64) == ARGV[1] then return -2 end
            for i = 2, #KEYS do
                if redis.call('INCR', KEYS[i]) == 1 then redis.call('EXPIRE', KEYS[i], ARGV[i*2+1]) end
            end
            redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final ConfigurableEnvironment environment;
    private final SmsProperties properties;
    private final LoginSourceIp sourceIp;
    private final HttpServletRequest request;
    private final LoginAlerts alerts;

    SmsRateLimiter(StringRedisTemplate redis, ConfigurableEnvironment environment, SmsProperties properties,
                   LoginSourceIp sourceIp, HttpServletRequest request, LoginAlerts alerts) {
        this.redis = redis;
        this.environment = environment;
        this.properties = properties;
        this.sourceIp = sourceIp;
        this.request = request;
        this.alerts = alerts;
    }

    /** 仅新生成的数字与上一次相同时返回 false，调用方重新抽取。 */
    boolean reserve(String phone, String key, String digest, String pending) {
        String number = AuthDigest.hmac(environment, "iam:sms:phone:" + phone);
        String ip = AuthDigest.hmac(environment, "iam:sms:ip:" + sourceIp.resolve(request));
        var keys = List.of(key, PREFIX + "resend:" + number, PREFIX + "hour:" + number,
                PREFIX + "day:" + number, PREFIX + "ip:" + ip, PREFIX + "total");
        Long result;
        try {
            result = redis.execute(RESERVE, keys, digest, pending, Integer.toString(properties.ttlSeconds()),
                    "1", Integer.toString(properties.resendSeconds()),
                    Integer.toString(properties.phonePerHour()), "3600",
                    Integer.toString(properties.phonePerDay()), "86400",
                    Integer.toString(properties.ipPerHour()), "3600",
                    Integer.toString(properties.totalPerHour()), "3600");
        } catch (RuntimeException failure) {
            throw unavailable();
        }
        if (Long.valueOf(-2).equals(result)) return false;
        if (result == null || result < 0) throw unavailable();
        if (result > 0) {
            alerts.rejected(SensitiveAction.SMS_SEND, List.of(number, ip, "total"));
            throw BusinessException.rateLimited(result);
        }
        return true;
    }

    private static BusinessException unavailable() {
        log.warn("SMS sending limits unavailable");
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
