package com.iam.infrastructure;

import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WechatSecretsTest {
    private final String first = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]);
    private final String second = Base64.getUrlEncoder().withoutPadding().encodeToString("z".repeat(32).getBytes());
    private final MockEnvironment env = new MockEnvironment().withProperty("IAM_WECHAT_KEK", first);
    private final WechatSecrets secrets = new WechatSecrets(env);

    @Test
    void randomizedAndBoundToClientAppAndVersion() {
        var value = secrets.encrypt("client", "wx", "mock-secret");
        assertThat(value.ciphertext()).doesNotContain("mock-secret");
        assertThat(secrets.encrypt("client", "wx", "mock-secret")).isNotEqualTo(value);
        assertThatThrownBy(() -> secrets.decrypt("other", "wx", value)).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThatThrownBy(() -> secrets.decrypt("client", "other", value)).hasMessage("AUTH_STATE_UNAVAILABLE");
        env.setProperty("IAM_WECHAT_KEK_V2", first);
        assertThatThrownBy(() -> secrets.decrypt("client", "wx", new WechatSecrets.Encrypted(value.ciphertext(), 2)))
                .hasMessage("AUTH_STATE_UNAVAILABLE");
    }

    @Test
    void rotationKeepsExistingCredentialsReadable() {
        var old = secrets.encrypt("client", "wx", "old");
        env.setProperty("IAM_WECHAT_KEK_VERSION", "2");
        assertThatThrownBy(() -> secrets.encrypt("client", "wx", "new")).hasMessage("AUTH_STATE_UNAVAILABLE");
        env.setProperty("IAM_WECHAT_KEK_V2", second);
        var current = secrets.encrypt("client", "wx", "new");
        assertThat(current.version()).isEqualTo(2);
        assertThat(secrets.decrypt("client", "wx", old)).isEqualTo("old");
        assertThat(secrets.decrypt("client", "wx", current)).isEqualTo("new");
        env.setProperty("IAM_JWK_KEK", second);
        assertThatThrownBy(() -> secrets.encrypt("client", "wx", "new")).hasMessage("AUTH_STATE_UNAVAILABLE");
    }
}
