package com.iam.admin.bff;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

class AdminBffClientTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(AdminBffClient.class);

    @Test
    void onlyAdminBffSecretIsConfigurable() {
        runner.withPropertyValues("IAM_CLIENT_ID=other", "IAM_ADMIN_BFF_CLIENT_SECRET=test-only")
                .run(context -> {
                    AdminBffClient client = context.getBean(AdminBffClient.class);
                    assertThat(client.clientId()).isEqualTo("iam-admin-web");
                    assertThat(client.requireClientSecret()).isEqualTo("test-only");
                    assertThat(client.toString()).doesNotContain("test-only");
                });
    }

    @Test
    void readsClientSecretLiterally() {
        runner.withPropertyValues("IAM_ADMIN_BFF_CLIENT_SECRET=${OTHER_SECRET}", "OTHER_SECRET=expanded")
                .run(context -> assertThat(context.getBean(AdminBffClient.class).requireClientSecret())
                        .isEqualTo("${OTHER_SECRET}"));
    }

    @Test
    void missingAdminSecretNeverFallsBackToBusinessSecret() {
        runner.withPropertyValues("IAM_ADMIN_BFF_CLIENT_SECRET=", "IAM_BFF_CLIENT_SECRET=other")
                .run(context -> assertThatIllegalStateException()
                        .isThrownBy(context.getBean(AdminBffClient.class)::requireClientSecret));
    }
}
