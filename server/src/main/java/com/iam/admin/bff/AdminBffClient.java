package com.iam.admin.bff;

import com.iam.client.ClientIds;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
final class AdminBffClient {
    private final String clientSecret;

    AdminBffClient(@Value("${IAM_ADMIN_BFF_CLIENT_SECRET:}") String clientSecret) {
        this.clientSecret = clientSecret;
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
