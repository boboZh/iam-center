package com.iam.auth;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

import com.iam.common.GlobalExceptionHandler;
import com.iam.common.LogSanitizer.AlertRule;
import com.iam.common.LogSanitizer.SensitiveAction;
import com.iam.common.LogSanitizer.SensitiveAlert;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

/** 登录、改密和微信绑定的旁路观测，不写失败额度，也不改变原来的拒绝结果。 */
@Component
final class LoginAlerts {
    private static final Logger log = LoggerFactory.getLogger(LoginAlerts.class);
    private static final int THRESHOLD = 3;
    private static final int WINDOW_SECONDS = 300;
    private static final int MERGE_SECONDS = 600;

    // 与管理操作的告警一致：GET/SET 原子观察滚动窗口，不续期已发送标记。
    // 仅保留最近三个不同请求；乱序到达不能使窗口右端或同一请求的时间倒退。
    private static final DefaultRedisScript<Long> OBSERVE = new DefaultRedisScript<>("""
            local now, window, threshold = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
            local events = cjson.decode(redis.call('GET', KEYS[1]) or '[]')
            local latest = now
            for _, event in ipairs(events) do latest = math.max(latest, event.at) end
            local cutoff = latest - window * 1000
            if now <= cutoff then return 0 end
            local recent = {}
            local observedAt = now
            for _, event in ipairs(events) do
                if event.id == ARGV[4] then
                    observedAt = math.max(observedAt, event.at)
                elseif event.at > cutoff then
                    table.insert(recent, event)
                end
            end
            table.insert(recent, {at=observedAt, id=ARGV[4]})
            table.sort(recent, function(a, b) return a.at > b.at end)
            while #recent > threshold do table.remove(recent) end
            redis.call('SET', KEYS[1], cjson.encode(recent), 'EX', window)
            if #recent == threshold and redis.call('SET', KEYS[2], '1', 'EX', ARGV[5], 'NX') then
                return 1
            end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final Clock clock;
    private final HttpServletRequest request;

    LoginAlerts(StringRedisTemplate redis, Clock clock, HttpServletRequest request) {
        this.redis = redis;
        this.clock = clock;
        this.request = request;
    }

    void rejected(List<String> subjects) {
        // 账号和来源 IP 都是此次 429 的主体，沿用限流键中带密钥的摘要。
        rejected(SensitiveAction.LOGIN, subjects);
    }

    void rejected(SensitiveAction action, List<String> subjects) {
        observe(action, subjects, AlertRule.REPEATED_429, WINDOW_SECONDS);
    }

    void bindingConflict(String subject, int window) {
        observe(SensitiveAction.WECHAT_BIND, List.of(subject), AlertRule.IDENTITY_CONFLICT, window);
    }

    private void observe(SensitiveAction action, List<String> subjects, AlertRule rule, int window) {
        UUID requestId;
        try {
            requestId = GlobalExceptionHandler.requestId(request);
        } catch (RuntimeException unavailableRequest) {
            log.error("Authentication alert request context unavailable");
            return;
        }
        for (String subject : subjects) {
            String key = "iam:alert:" + action + ":" + subject + ":" + rule;
            try {
                Long emit = redis.execute(OBSERVE, List.of(key, key + ":sent"),
                        Long.toString(clock.millis()), Integer.toString(window),
                        Integer.toString(THRESHOLD), requestId.toString(), Integer.toString(MERGE_SECONDS));
                if (Long.valueOf(1).equals(emit)) {
                    log.warn("Authentication alert {}", new SensitiveAlert(action,
                            rule, THRESHOLD, window, requestId));
                }
            } catch (RuntimeException unavailableAlert) {
                // 观测故障不覆盖原拒绝，也不阻止另一主体的观测。只输出安全定位信息。
                log.error("Authentication alert unavailable for request {}", requestId);
            }
        }
    }
}
