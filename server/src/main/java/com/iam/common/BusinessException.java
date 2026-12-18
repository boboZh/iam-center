package com.iam.common;

import java.util.Objects;

public final class BusinessException extends RuntimeException {
    private final ErrorCode code;
    private final String bindingTicket;
    private final Long retryAfter;

    public BusinessException(ErrorCode code) {
        this(code, null, null);
        if (code == ErrorCode.UNBOUND_EXTERNAL_IDENTITY || code == ErrorCode.RATE_LIMITED) {
            throw new IllegalArgumentException("Use unbound() or rateLimited() for this error");
        }
    }

    private BusinessException(ErrorCode code, String bindingTicket, Long retryAfter) {
        super(Objects.requireNonNull(code).name());
        this.code = code;
        this.bindingTicket = bindingTicket;
        this.retryAfter = retryAfter;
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
