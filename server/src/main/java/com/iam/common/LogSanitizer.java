package com.iam.common;

import java.util.UUID;

import ch.qos.logback.classic.pattern.ClassicConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.classic.spi.StackTraceElementProxy;

/**
 * 不解析任意文本：无标签的密码、授权码或 RT 无法可靠识别。
 * 仅允许显式安全类型，禁止拼接消息、参数 toString、MDC 和异常消息进入输出。
 */
public final class LogSanitizer extends ClassicConverter {
    public record GuardAlert(long count, long oldestSeconds) {}

    public record OutboxAlert(long backlog, long deadLetters, long oldestSeconds) {}

    public enum SensitiveAction { ACCOUNT_RESET_PASSWORD, MEMBER_REMOVE, SUBSCRIPTION_DISABLE, LOGIN, CHANGE_PASSWORD, WECHAT_BIND }
    public enum AlertRule { REPEATED_429, SUCCESS_THRESHOLD, IDENTITY_CONFLICT }
    public record SensitiveAlert(SensitiveAction action, AlertRule rule, int threshold, int windowSeconds,
                                 UUID requestId) {}

    @Override
    public String convert(ILoggingEvent event) {
        StringBuilder output = new StringBuilder();
        if (event.getArgumentArray() != null) {
            for (Object value : event.getArgumentArray()) {
                if (value instanceof UUID id) {
                    output.append(" id=").append(id);
                } else if (value instanceof GuardAlert alert) {
                    output.append(" overdueGuards=").append(alert.count())
                            .append(" oldestSeconds=").append(alert.oldestSeconds());
                } else if (value instanceof OutboxAlert alert) {
                    output.append(" outboxBacklog=").append(alert.backlog())
                            .append(" deadLetters=").append(alert.deadLetters())
                            .append(" oldestSeconds=").append(alert.oldestSeconds());
                } else if (value instanceof SensitiveAlert alert) {
                    output.append(" action=").append(alert.action().name())
                            .append(" rule=").append(alert.rule().name())
                            .append(" threshold=").append(alert.threshold())
                            .append(" windowSeconds=").append(alert.windowSeconds())
                            .append(" request_id=").append(alert.requestId());
                } else if (value instanceof ErrorCode code) {
                    output.append(" code=").append(code.name());
                }
            }
        }
        IThrowableProxy failure = event.getThrowableProxy();
        if (failure != null) {
            output.append(" exception=").append(failure.getClassName());
            StackTraceElementProxy[] frames = failure.getStackTraceElementProxyArray();
            if (frames != null && frames.length > 0) {
                output.append(" at ").append(frames[0].getStackTraceElement());
            }
        }
        return output.isEmpty() ? "[REDACTED]" : output.toString().stripLeading();
    }

    public static String maskPhone(String phone) {
        String digits = InputNormalizer.phone(phone);
        return digits.substring(0, 3) + "****" + digits.substring(7);
    }
}
