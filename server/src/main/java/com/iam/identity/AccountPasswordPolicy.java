package com.iam.identity;

import java.security.SecureRandom;

/** 按账号类型选择，仅用于生成或设置新密码。 */
public enum AccountPasswordPolicy {
    PERSONAL(8, 3),
    TENANT_ADMIN(12, 3),
    PLATFORM(16, 4);

    private static final int MAX_LENGTH = 32;
    private static final int GENERATED_LENGTH = 24;
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String DIGITS = "0123456789";
    private static final String SYMBOLS = "!@#$%^&*()-_=+";
    private static final String ALLOWED = UPPER + LOWER + DIGITS + SYMBOLS;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final int minLength;
    private final int minCategories;

    AccountPasswordPolicy(int minLength, int minCategories) {
        this.minLength = minLength;
        this.minCategories = minCategories;
    }

    public void validate(String password) {
        if (!accepts(password)) {
            throw new IllegalArgumentException(name() + " 密码须为 " + minLength + "～" + MAX_LENGTH
                    + " 位，仅限英文大写、小写、数字和 " + SYMBOLS + "，至少包含 " + minCategories + " 类");
        }
    }

    public String generate() {
        String candidate;
        do {
            StringBuilder password = new StringBuilder(GENERATED_LENGTH);
            for (int i = 0; i < GENERATED_LENGTH; i++) {
                password.append(ALLOWED.charAt(RANDOM.nextInt(ALLOWED.length())));
            }
            candidate = password.toString();
        } while (!accepts(candidate));
        return candidate;
    }

    private boolean accepts(String password) {
        if (password == null || password.length() < minLength || password.length() > MAX_LENGTH) {
            return false;
        }
        boolean upper = false;
        boolean lower = false;
        boolean digit = false;
        boolean symbol = false;
        for (int i = 0; i < password.length(); i++) {
            char c = password.charAt(i);
            if (UPPER.indexOf(c) >= 0) {
                upper = true;
            } else if (LOWER.indexOf(c) >= 0) {
                lower = true;
            } else if (DIGITS.indexOf(c) >= 0) {
                digit = true;
            } else if (SYMBOLS.indexOf(c) >= 0) {
                symbol = true;
            } else {
                return false;
            }
        }
        int categories = (upper ? 1 : 0) + (lower ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0);
        return categories >= minCategories;
    }
}
