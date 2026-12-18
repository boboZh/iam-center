package com.iam.common;

import java.util.function.Function;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class InputNormalizerTest {
    @Test
    void usernames() {
        assertThat(InputNormalizer.username("  IAM_User \t")).isEqualTo("iam_user");
        assertThat(InputNormalizer.username("1".repeat(64))).hasSize(64);
        rejects(InputNormalizer::username, null, " ", " 01234567890 ", "x".repeat(65));
    }

    @Test
    void tenantCodes() {
        assertThat(InputNormalizer.tenantCode("a")).isEqualTo("a");
        assertThat(InputNormalizer.tenantCode("a0_" + "b".repeat(29))).hasSize(32);
        rejects(InputNormalizer::tenantCode, null, "", "Abc", "a ", "0a", "_b", "a-b", "a".repeat(33));
    }

    @Test
    void phones() {
        assertThat(InputNormalizer.phone(" \t+86 138 1234\n5678 ")).isEqualTo("13812345678");
        assertThat(InputNormalizer.phone("01234567890")).isEqualTo("01234567890");
        assertThat(LogSanitizer.maskPhone("+8613812345678")).isEqualTo("138****5678");
        rejects(InputNormalizer::phone, null, "", "138-12345678", "8613812345678", "+8 613812345678",
                "1381234567", "138123456789", "1381234567a", "１２３４５６７８９０１");
    }

    private void rejects(Function<String, String> normalize, String... inputs) {
        for (String input : inputs) {
            var error = assertThrows(BusinessException.class, () -> normalize.apply(input));
            assertThat(error.code()).isEqualTo(ErrorCode.INVALID_REQUEST);
        }
    }
}
