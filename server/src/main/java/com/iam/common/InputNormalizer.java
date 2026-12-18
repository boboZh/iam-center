package com.iam.common;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class InputNormalizer {
    private static final Pattern PHONE = Pattern.compile("[0-9]{11}");
    private static final Pattern TENANT_CODE = Pattern.compile("[a-zA-Z][a-zA-Z0-9]{1,19}");
    private static final Set<String> RESERVED_TENANT_CODES = Set.of("admin", "system", "platform", "iam", "root");
    private static final Pattern EDGE_SPACE = Pattern.compile("(?U)^\\s+|(?<!\\s)\\s+$");
    private static final Pattern SPACE = Pattern.compile("(?U)\\s+");

    private InputNormalizer() {}

    public static String username(String input) {
        String value = trimmed(input).toLowerCase(Locale.ROOT);
        if (value.codePointCount(0, value.length()) > 64 || PHONE.matcher(value).matches()) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return value;
    }

    public static String tenantCode(String input) {
        String value = trimmed(input);
        // 先限制为 ASCII，避免 Unicode 大小写转换将其他字符映射为合法编码。
        if (!TENANT_CODE.matcher(value).matches()) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        String code = value.toLowerCase(Locale.ROOT);
        if (RESERVED_TENANT_CODES.contains(code)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return code;
    }

    public static String phone(String input) {
        String value = trimmed(input);
        if (value.startsWith("+86")) {
            value = value.substring(3);
        }
        value = SPACE.matcher(value).replaceAll("");
        if (!PHONE.matcher(value).matches()) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return value;
    }

    private static String trimmed(String value) {
        return required(EDGE_SPACE.matcher(required(value)).replaceAll(""));
    }

    private static String required(String value) {
        if (value == null || value.isBlank()) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return value;
    }
}
