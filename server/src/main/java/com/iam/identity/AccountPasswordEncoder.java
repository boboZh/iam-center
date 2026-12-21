package com.iam.identity;

import java.nio.charset.StandardCharsets;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/** 仅用于账号密码，保持与 V3 引导账号相同的存储格式。 */
@Component
public final class AccountPasswordEncoder {

    private static final String PREFIX = "{bcrypt}";
    private static final int MAX_BYTES = 72;

    private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder();

    public String encode(AccountPasswordPolicy policy, String password) {
        policy.validate(password);
        return PREFIX + bcrypt.encode(password);
    }

    // 旧密码可能不符合现行建号规则，核验时保留原有输入边界。
    public boolean matches(String password, String passwordHash) {
        if (!isVerifiable(password) || passwordHash == null || !passwordHash.startsWith(PREFIX)) {
            return false;
        }
        try {
            return bcrypt.matches(password, passwordHash.substring(PREFIX.length()));
        } catch (IllegalArgumentException invalidHash) {
            return false;
        }
    }

    private static boolean isVerifiable(String password) {
        if (password == null || password.isEmpty() || password.length() > MAX_BYTES) {
            return false;
        }
        // getBytes 会替换孤立代理项，必须先校验，避免不同输入被编码成同一密码。
        return StandardCharsets.UTF_8.newEncoder().canEncode(password)
                && password.getBytes(StandardCharsets.UTF_8).length <= MAX_BYTES;
    }
}
