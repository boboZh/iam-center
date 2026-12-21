package com.iam.common;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

class CredentialPropertiesTest {
    @Test
    void keepsSourcePriorityAndLiteralValuesWithoutChangingOrdinaryResolution() {
        var environment = new MockEnvironment().withProperty("KEY", "fallback")
                .withProperty("OTHER", "expanded").withProperty("ordinary", "${OTHER}");
        String raw = "  ${OTHER}\\${UNDEFINED}${OTHER:default}  ";
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource(
                "test", Map.of("KEY", raw, "EMPTY", "")));

        assertThat(CredentialProperties.require(environment, "KEY")).isEqualTo(raw);
        assertThat(CredentialProperties.require(environment, "EMPTY")).isEmpty();
        assertThat(environment.getRequiredProperty("ordinary")).isEqualTo("expanded");
    }

    @Test
    void rejectsNonStringWithoutExposingValueOrUsingFallback() {
        var environment = new MockEnvironment().withProperty("KEY", "fallback");
        environment.getPropertySources().addFirst(new SystemEnvironmentPropertySource(
                "test", Map.of("KEY", 123456)));

        assertThatIllegalStateException().isThrownBy(() -> CredentialProperties.require(environment, "KEY"))
                .withMessage("KEY 必须是字符串");
    }
}
