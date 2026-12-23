package com.iam.auth;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.iam.common.BusinessException;
import com.iam.common.CredentialProperties;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer.SensitiveAction;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

/** 登录只累计失败。成功请求只查询窗口，不增加次数，也不清除已有失败。 */
@Component
final class LoginFailures {
    private static final DefaultRedisScript<Long> CHECK = new DefaultRedisScript<>("""
            local retry=0
            for i,key in ipairs(KEYS) do
                local value=redis.call('GET',key)
                if value then
                    local ttl=redis.call('PTTL',key)
                    if not string.match(value,'^[1-9]%d*$') or #value>18 or ttl<0 then return -1 end
                    if tonumber(value)>=tonumber(ARGV[i]) then retry=math.max(retry,1,math.ceil(ttl/1000)) end
                end
            end
            return retry
            """, Long.class);
    private static final DefaultRedisScript<Long> FAIL = new DefaultRedisScript<>("""
            for _,key in ipairs(KEYS) do
                local value=redis.call('GET',key)
                if value and (not string.match(value,'^[1-9]%d*$') or #value>18 or redis.call('PTTL',key)<0) then return -1 end
            end
            for _,key in ipairs(KEYS) do
                if redis.call('INCR',key)==1 then redis.call('EXPIRE',key,ARGV[1]) end
            end
            return 0
            """, Long.class);
    private final StringRedisTemplate redis;
    private final ConfigurableEnvironment environment;
    private final LoginAlerts alerts;
    private final int accountLimit;
    private final int ipLimit;
    private final int window;

    LoginFailures(StringRedisTemplate redis, ConfigurableEnvironment environment, LoginAlerts alerts,
                  @Value("${iam.login.account-failures:5}") int accountLimit,
                  @Value("${iam.login.ip-failures:60}") int ipLimit,
                  @Value("${iam.login.window-seconds:300}") int window) {
        org.springframework.util.Assert.isTrue(accountLimit > 0 && ipLimit > 0 && window > 0, "登录限流配置须为正数");
        this.redis = redis;
        this.environment = environment;
        this.alerts = alerts;
        this.accountLimit = accountLimit;
        this.ipLimit = ipLimit;
        this.window = window;
    }

    List<String> keys(String account, String ip) {
        return List.of("iam:limit:login:account:" + digest("account:" + account),
                "iam:limit:login:ip:" + digest("ip:" + ip));
    }

    // 微信登录码核验之前没有可信账号标识，只使用来源维度。
    List<String> source(String ip) {
        return List.of("iam:limit:login:ip:" + digest("ip:" + ip));
    }

    void checkSource(List<String> source) {
        check(source, Integer.toString(ipLimit));
    }

    void check(List<String> keys) {
        check(keys, Integer.toString(accountLimit), Integer.toString(ipLimit));
    }

    private void check(List<String> keys, String... limits) {
        Long retry = redis.execute(CHECK, keys, (Object[]) limits);
        if (retry == null || retry < 0) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        if (retry > 0) {
            alerts.rejected(keys);
            throw BusinessException.rateLimited(retry);
        }
    }

    void failed(List<String> keys) {
        Long result = redis.execute(FAIL, keys, Integer.toString(window));
        if (result == null || result < 0) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    /** 改密只复用主体摘要和告警窗口算法，不读写登录失败计数。 */
    void passwordChangeRejected(UUID actor) {
        String subject = digest("change-password:account:" + actor);
        alerts.rejected(SensitiveAction.CHANGE_PASSWORD, List.of(subject));
    }

    String wechatSubject(String appId, String openid) {
        return digest("wechat-bind:" + appId.length() + ":" + appId + openid);
    }

    private String digest(String value) {
        try {
            byte[] secret = java.util.Base64.getUrlDecoder().decode(CredentialProperties.randomValue(environment, "IAM_JWK_KEK"));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(("iam:login:limits:" + value).getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException | IllegalStateException invalidConfiguration) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
