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
        assertThat(InputNormalizer.tenantCode("  SHjd9\t")).isEqualTo("shjd9");
        assertThat(InputNormalizer.tenantCode("a0")).isEqualTo("a0");
        assertThat(InputNormalizer.tenantCode("a".repeat(20))).hasSize(20);
        rejects(InputNormalizer::tenantCode, null, "", " ", "a ", "0a", "a_b", "a-b", "a b", "Ka", "a".repeat(21),
                " ADMIN ", "System", "platform", "iam", "root");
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
