package com.iam.common;

import java.util.Objects;

public final class BusinessException extends RuntimeException {
    private final ErrorCode code;
    private final String bindingTicket;
    private final Long retryAfter;
    private final String displayMessage;

    public BusinessException(ErrorCode code) {
        this(code, null, null);
        if (code == ErrorCode.UNBOUND_EXTERNAL_IDENTITY || code == ErrorCode.RATE_LIMITED) {
            throw new IllegalArgumentException("Use unbound() or rateLimited() for this error");
        }
    }

    private BusinessException(ErrorCode code, String bindingTicket, Long retryAfter) {
        this(code, bindingTicket, retryAfter, code.message());
    }

    private BusinessException(ErrorCode code, String bindingTicket, Long retryAfter, String displayMessage) {
        super(Objects.requireNonNull(code).name());
        this.displayMessage = displayMessage;
        this.code = code;
        this.bindingTicket = bindingTicket;
        this.retryAfter = retryAfter;
    }

    public static BusinessException unmatchedPhone() {
        return new BusinessException(ErrorCode.ACCESS_DENIED, null, null, "未匹配到个人账号，请联系租户管理员邀请您加入企业");
    }

    String displayMessage() {
        return displayMessage;
    }

    public static BusinessException unbound(String ticket) {
        if (ticket == null || ticket.isBlank()) {
            throw new IllegalArgumentException("Missing binding ticket");
        }
        return new BusinessException(ErrorCode.UNBOUND_EXTERNAL_IDENTITY, ticket, null);
    }

    public static BusinessException rateLimited(long seconds) {
        if (seconds < 1 || seconds > 9_007_199_254_740_991L) {
            throw new IllegalArgumentException("Invalid Retry-After");
        }
        return new BusinessException(ErrorCode.RATE_LIMITED, null, seconds);
    }

    public ErrorCode code() {
        return code;
    }

    String bindingTicket() {
        return bindingTicket;
    }

    Long retryAfter() {
        return retryAfter;
    }
}
