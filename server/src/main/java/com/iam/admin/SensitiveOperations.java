package com.iam.admin;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.LogSanitizer.AlertRule;
import com.iam.common.LogSanitizer.SensitiveAction;
import com.iam.common.LogSanitizer.SensitiveAlert;
import com.iam.infrastructure.RedisRateLimiter;
import com.iam.infrastructure.RedisRateLimiter.Limit;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Positive;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

@Component
@EnableConfigurationProperties(SensitiveOperations.Settings.class)
class SensitiveOperations {
    @Validated
    @ConfigurationProperties("iam.sensitive")
    record Settings(@DefaultValue("3") @Positive int repeatedLimitThreshold,
                    @DefaultValue("300") @Positive int repeatedLimitSeconds,
                    @DefaultValue("600") @Positive int mergeSeconds,
                    @DefaultValue @Valid PasswordReset passwordReset,
                    @DefaultValue @Valid MemberRemoval memberRemoval,
                    @DefaultValue @Valid SubscriptionDisable subscriptionDisable) {}

    record PasswordReset(@DefaultValue("900") @Positive int windowSeconds,
                         @DefaultValue("3") @Positive int perTarget,
                         @DefaultValue("10") @Positive int perActor,
                         @DefaultValue("5") @Positive int alertTargets) {}

    record MemberRemoval(@DefaultValue("60") @Positive int windowSeconds,
                         @DefaultValue("10") @Positive int perActor,
                         @DefaultValue("300") @Positive int alertSeconds,
                         @DefaultValue("20") @Positive int alertMembers) {}

    record SubscriptionDisable(@DefaultValue("600") @Positive int windowSeconds,
                               @DefaultValue("5") @Positive int perActor,
                               @DefaultValue("3") @Positive int alertTenants) {}

    private static final Logger log = LoggerFactory.getLogger(SensitiveOperations.class);

    // 保留最近 threshold 个不同事件的最后发生时间，足以判断滚动窗口是否达标。
    // 仅用现有 ACL 的 GET/SET。合并期间仍更新窗口，但不续期合并键。
    private static final DefaultRedisScript<Long> OBSERVE = new DefaultRedisScript<>("""
            local now, window, threshold = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
            local events = cjson.decode(redis.call('GET', KEYS[1]) or '[]')
            -- 应用取时先于脚本执行，并发上报可能乱序。窗口右端和同一目标的时间都不能倒退。
            local latest = now
            for _, event in ipairs(events) do
                latest = math.max(latest, event.at)
            end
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

    private final RedisRateLimiter limiter;
    private final StringRedisTemplate redis;
    private final Clock clock;
    private final HttpServletRequest request;
    private final Settings settings;

    SensitiveOperations(RedisRateLimiter limiter, StringRedisTemplate redis, Clock clock,
                        HttpServletRequest request, Settings settings) {
        this.limiter = limiter;
        this.redis = redis;
        this.clock = clock;
        this.request = request;
        this.settings = settings;
    }

    void checkPasswordReset(UUID actor, UUID target) {
        var policy = settings.passwordReset();
        var actorLimit = new Limit("reset:actor:" + actor, policy.perActor());
        if (target == null) {
            // 非规范目标只扣操作者额度，不能用原始路径生成 Redis 键。
            check(SensitiveAction.ACCOUNT_RESET_PASSWORD, actor, policy.windowSeconds(), actorLimit);
            return;
        }
        check(SensitiveAction.ACCOUNT_RESET_PASSWORD, actor, policy.windowSeconds(),
                new Limit("reset:target:" + target, policy.perTarget()), actorLimit);
    }

    void passwordReset(UUID actor, UUID target) {
        var policy = settings.passwordReset();
        success(SensitiveAction.ACCOUNT_RESET_PASSWORD, actor, target, policy.alertTargets(), policy.windowSeconds());
    }

    void checkInvitation(UUID actor) {
        check(SensitiveAction.INVITATION_WRITE, actor, 60, new Limit("invitation:write:" + actor, 30));
    }

    void checkMemberRemoval(UUID tenant, UUID actor) {
        var policy = settings.memberRemoval();
        check(SensitiveAction.MEMBER_REMOVE, actor, policy.windowSeconds(),
                new Limit("remove:" + tenant + ":" + actor, policy.perActor()));
    }

    void memberRemoved(UUID tenant, UUID membership) {
        var policy = settings.memberRemoval();
        success(SensitiveAction.MEMBER_REMOVE, tenant, membership, policy.alertMembers(), policy.alertSeconds());
    }

    void checkSubscriptionDisable(UUID actor) {
        var policy = settings.subscriptionDisable();
        check(SensitiveAction.SUBSCRIPTION_DISABLE, actor, policy.windowSeconds(),
                new Limit("subscription:disable:" + actor, policy.perActor()));
    }

    void subscriptionDisabled(UUID actor, UUID tenant) {
        var policy = settings.subscriptionDisable();
        success(SensitiveAction.SUBSCRIPTION_DISABLE, actor, tenant, policy.alertTenants(), policy.windowSeconds());
    }

    void check(SensitiveAction action, UUID actor, int windowSeconds, Limit... limits) {
        try {
            limiter.check(windowSeconds, limits);
        } catch (BusinessException failure) {
            if (failure.code() == ErrorCode.RATE_LIMITED) {
                observe(action, AlertRule.REPEATED_429, actor, GlobalExceptionHandler.requestId(request),
                        settings.repeatedLimitThreshold(), settings.repeatedLimitSeconds());
            }
            throw failure;
        }
    }

    /** 仅在业务提交后调用。按主体和操作统计窗口内不同的目标。 */
    void success(SensitiveAction action, UUID subject, UUID target, int threshold, int windowSeconds) {
        observe(action, AlertRule.SUCCESS_THRESHOLD, subject, target, threshold, windowSeconds);
    }

    private void observe(SensitiveAction action, AlertRule rule, UUID subject, UUID event,
                         int threshold, int windowSeconds) {
        UUID requestId = GlobalExceptionHandler.requestId(request);
        String key = "iam:alert:" + action + ":" + subject + ":" + rule;
        try {
            Long emit = redis.execute(OBSERVE, List.of(key, key + ":sent"), Long.toString(clock.millis()),
                    Integer.toString(windowSeconds), Integer.toString(threshold), event.toString(),
                    Integer.toString(settings.mergeSeconds()));
            if (Long.valueOf(1).equals(emit)) {
                log.warn("Sensitive operation {}", new SensitiveAlert(action, rule, threshold, windowSeconds, requestId));
            }
        } catch (RuntimeException failure) {
            // 保留原 429 或已提交的结果，尤其不能丢失一次性凭证。
            log.error("Sensitive operation alert unavailable for request {}", requestId);
        }
    }
}
