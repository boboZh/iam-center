package com.iam.common.v2;

public final class CommandConflict extends RuntimeException {
    public enum Code { VERSION_CONFLICT, REQUEST_CONFLICT, ROLE_CONTEXT_CHANGED }

    private final Code code;

    public CommandConflict(Code code) {
        super(code.name());
        this.code = code;
    }

    public Code code() {
        return code;
    }
}
