package com.iam.auth;

import java.util.List;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer.SensitiveAction;
import com.iam.identity.WechatIdentities;
import com.iam.identity.WechatPhoneVerifyProvider;
import com.iam.infrastructure.RedisRateLimiter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

@Component
final class WechatBindingService {
    private final WechatBindingTickets tickets;
    private final WechatRegistrations registrations;
    private final WechatPhoneVerifyProvider phones;
    private final WechatAccessTokens tokens;
    private final WechatIdentities identities;
    private final WechatLoginService login;
    private final LoginFailures failures;
    private final LoginAlerts alerts;
    private final RedisRateLimiter limiter;
    private final int maximum;
    private final int window;

    WechatBindingService(WechatBindingTickets tickets, WechatRegistrations registrations, WechatPhoneVerifyProvider phones,
                         WechatAccessTokens tokens, WechatIdentities identities, WechatLoginService login, LoginFailures failures, LoginAlerts alerts,
                         RedisRateLimiter limiter, @Value("${iam.wechat.bind-requests:5}") int maximum,
                         @Value("${iam.wechat.bind-window-seconds:600}") int window) {
        Assert.isTrue(maximum > 0 && window > 0, "微信绑定限流配置须为正数");
        this.tickets = tickets;
        this.registrations = registrations;
        this.phones = phones;
        this.tokens = tokens;
        this.identities = identities;
        this.login = login;
        this.failures = failures;
        this.alerts = alerts;
        this.limiter = limiter;
        this.maximum = maximum;
        this.window = window;
    }

    WechatLoginService.Result bind(String ticket, String phoneCode, String agent) {
        var context = tickets.consume(ticket);
        var mapping = context.mapping();
        String subject = failures.wechatSubject(mapping.appId(), context.openid());
        try {
            limiter.check(window, new RedisRateLimiter.Limit("wechat-bind:" + subject, maximum));
            var client = registrations.requireCurrent(mapping);
            // 微信网络请求不占用数据库事务，任何失败均不恢复已消费的票据。
            var phoneContext = new WechatPhoneVerifyProvider.PhoneContext(mapping.appId(),
                    () -> tokens.forPhone(mapping));
            String phone = phones.verify(phoneContext, phoneCode);
            var target = identities.personal(phone);
            var account = target.account();
            AuthFailureAudit.authenticated(account);
            identities.requireBindable(target, mapping.appId(), context.openid());
            // 使用插入语句返回的绑定 ID，与会话一起提交。
            return login.issue(client, account, agent, "WECHAT_BIND",
                    () -> identities.bind(account, phone, mapping.appId(), context.openid()));
        } catch (BusinessException rejected) {
            if (rejected.code() == ErrorCode.RATE_LIMITED) {
                alerts.rejected(SensitiveAction.WECHAT_BIND, List.of(subject));
            } else if (rejected.code() == ErrorCode.IDENTITY_CONFLICT) {
                alerts.bindingConflict(subject, window);
            }
            throw rejected;
        }
    }
}
