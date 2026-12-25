package com.iam.common;

import java.util.UUID;

import ch.qos.logback.classic.pattern.ClassicConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;

/** 控制台统一出口。告警保持固定字段，正文与完整异常链共用脱敏规则。 */
public final class LogSanitizer extends ClassicConverter {
    public record GuardAlert(long count, long oldestSeconds) {}

    public record OutboxAlert(long backlog, long deadLetters, long oldestSeconds) {}

    public enum SensitiveAction { ACCOUNT_RESET_PASSWORD, MEMBER_REMOVE, INVITATION_WRITE, SUBSCRIPTION_DISABLE, LOGIN, CHANGE_PASSWORD, WECHAT_BIND, SMS_SEND }
    public enum AlertRule { REPEATED_429, SUCCESS_THRESHOLD, IDENTITY_CONFLICT }
    public record SensitiveAlert(SensitiveAction action, AlertRule rule, int threshold, int windowSeconds,
                                 UUID requestId) {}

    @Override
    public String convert(ILoggingEvent event) {
        String trace = event.getThrowableProxy() == null ? ""
                : System.lineSeparator() + ThrowableProxyUtil.asString(event.getThrowableProxy()).stripTrailing();
        Object[] args = event.getArgumentArray();
        if (args != null && args.length == 1 && args[0] instanceof SensitiveAlert alert) {
            // 固定告警只含枚举、整数和服务端 UUID。UUID 中连续的数字仍须原样关联审计。
            return "action=" + alert.action() + " rule=" + alert.rule() + " threshold=" + alert.threshold()
                    + " windowSeconds=" + alert.windowSeconds() + " request_id=" + alert.requestId()
                    + LogRedactor.redact(trace);
        }
        return LogRedactor.redact(formatMessage(event) + trace);
    }

    private String formatMessage(ILoggingEvent event) {
        Object[] args = event.getArgumentArray();
        if (args != null && args.length == 1) {
            if (args[0] instanceof GuardAlert alert) {
                return "overdueGuards=" + alert.count() + " oldestSeconds=" + alert.oldestSeconds();
            }
            if (args[0] instanceof OutboxAlert alert) {
                return "outboxBacklog=" + alert.backlog() + " deadLetters=" + alert.deadLetters()
                        + " oldestSeconds=" + alert.oldestSeconds();
            }
        }
        return event.getFormattedMessage();
    }

    public static String maskPhone(String phone) {
        String digits = InputNormalizer.phone(phone);
        return digits.substring(0, 3) + "****" + digits.substring(7);
    }
}
