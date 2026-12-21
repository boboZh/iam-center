package com.iam.admin.bff;

import com.iam.client.ClientIds;
import com.iam.common.CredentialProperties;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.stereotype.Component;

@Component
final class AdminBffClient {
    private final String clientSecret;

    AdminBffClient(ConfigurableEnvironment environment) {
        this.clientSecret = CredentialProperties.find(environment, "IAM_ADMIN_BFF_CLIENT_SECRET").orElse("");
    }

    String clientId() {
        return ClientIds.ADMIN_WEB;
    }

    String requireClientSecret() {
        if (clientSecret.isBlank()) {
            throw new IllegalStateException("管理端 BFF 未配置客户端密钥");
        }
        return clientSecret;
    }
}
