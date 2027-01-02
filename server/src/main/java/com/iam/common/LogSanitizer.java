package com.iam.common;

import java.util.Arrays;
import java.util.Set;
import java.util.UUID;

import ch.qos.logback.classic.pattern.ClassicConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import com.iam.common.v2.CommandConflict;
import jakarta.servlet.http.HttpServletRequest;

/** 控制台统一出口。告警保持固定字段，正文与完整异常链共用脱敏规则。 */
public final class LogSanitizer extends ClassicConverter {
    public record GuardAlert(long count, long oldestSeconds) {}

    public record OutboxAlert(long backlog, long deadLetters, long oldestSeconds) {}

    public enum SensitiveAction { ACCOUNT_RESET_PASSWORD, MEMBER_REMOVE, INVITATION_WRITE, SUBSCRIPTION_DISABLE, LOGIN, CHANGE_PASSWORD, WECHAT_BIND, SMS_SEND }
    public enum AlertRule { REPEATED_429, SUCCESS_THRESHOLD, IDENTITY_CONFLICT }
    public record SensitiveAlert(SensitiveAction action, AlertRule rule, int threshold, int windowSeconds,
                                 UUID requestId) {}

    /** 仅从服务端请求属性取号。普通 UUID 参数、请求头和消息模板都不能声明可信编号。 */
    public static final class CommandFailure {
        private static final Set<String> NODE_ACTIONS = Set.of(
                "org.create", "org.edit", "org.update", "org.move", "org.status");
        private final UUID requestId;
        private final String summary;
        private final String details;

        private CommandFailure(HttpServletRequest http, String summary, String details) {
            this.requestId = GlobalExceptionHandler.requestId(http);
            this.summary = summary;
            this.details = details;
        }

        public static CommandFailure nodeAuditUnavailable(HttpServletRequest http, String action, String reason) {
            String safeAction = action != null && NODE_ACTIONS.contains(action) ? action : "unknown";
            return new CommandFailure(http, "Node command audit unavailable",
                    " action=" + safeAction + " reason=" + safeReason(reason));
        }

        public static CommandFailure affiliationAuditUnavailable(HttpServletRequest http, String reason) {
            return new CommandFailure(http, "Affiliation audit unavailable", " reason=" + safeReason(reason));
        }

        public static CommandFailure policyAuditUnavailable(HttpServletRequest http, String reason) {
            return new CommandFailure(http, "Policy audit unavailable", " reason=" + safeReason(reason));
        }

        public static CommandFailure nodeWriteFailed(HttpServletRequest http) {
            return new CommandFailure(http, "Node command failed", "");
        }

        public static CommandFailure affiliationWriteFailed(HttpServletRequest http) {
            return new CommandFailure(http, "Affiliation write failed", "");
        }

        private static String safeReason(String reason) {
            if ("INTERNAL_ERROR".equals(reason)
                    || Arrays.stream(ErrorCode.values()).anyMatch(code -> code.name().equals(reason))
                    || Arrays.stream(CommandConflict.Code.values()).anyMatch(code -> code.name().equals(reason))) {
                return reason;
            }
            return "UNKNOWN";
        }
    }

    @Override
    public String convert(ILoggingEvent event) {
        String trace = event.getThrowableProxy() == null ? ""
                : System.lineSeparator() + ThrowableProxyUtil.asString(event.getThrowableProxy()).stripTrailing();
        Object[] args = event.getArgumentArray();
        if (args != null && args.length == 1 && args[0] instanceof CommandFailure failure) {
            return failure.summary + " for request " + failure.requestId + failure.details + LogRedactor.redact(trace);
        }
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
