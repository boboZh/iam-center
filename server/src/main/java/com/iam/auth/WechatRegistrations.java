package com.iam.auth;

import java.util.Set;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.CredentialProperties;
import com.iam.common.ErrorCode;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

@Component
final class WechatRegistrations {
    private final JdbcTemplate jdbc;
    private final JdbcRegisteredClientRepository clients;
    private final ConfigurableEnvironment environment;
    private final Set<String> secretRefs;

    WechatRegistrations(JdbcTemplate jdbc, ConfigurableEnvironment environment,
                        @Value("${iam.wechat.secret-refs:WECHAT_REPORT_APP_SECRET}") Set<String> secretRefs) {
        this.jdbc = jdbc;
        this.clients = new JdbcRegisteredClientRepository(jdbc);
        this.environment = environment;
        this.secretRefs = secretRefs;
    }

    record Mapping(String clientId, String registrationId, UUID productId, String productCode,
                   String appId, String secretRef) {
        @Override public String toString() { return "WechatMapping[REDACTED]"; }
    }

    record Client(RegisteredClient registration, Mapping mapping, boolean productActive) {}

    Client requireActiveProduct(String clientId) {
        var client = registered(clientId);
        if (!client.productActive()) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return client;
    }

    // 产品停用时仍返回登记信息，刷新入口需要据此核对 RT 归属和重放。
    Client registered(String clientId) {
        if (!clientId.matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        var client = clients.findByClientId(clientId);
        if (client == null || client.getClientSecret() != null
                || !client.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.NONE))
                || !client.getAuthorizationGrantTypes().equals(Set.of(new AuthorizationGrantType("urn:iam:wechat-mini")))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        var registrations = jdbc.query("""
                SELECT p.id,p.product_code,m.wechat_app_id,m.wechat_app_secret_ref,
                       p.status='ACTIVE' AS product_active
                FROM iam_client_metadata m JOIN iam_product p ON p.id=m.product_id
                WHERE m.registered_client_id=? AND m.client_type='WECHAT_MINI' AND p.product_code='FORM'
                """, (r, i) -> {
            var mapping = new Mapping(clientId, client.getId(), r.getObject("id", UUID.class),
                    r.getString("product_code"), r.getString("wechat_app_id"), r.getString("wechat_app_secret_ref"));
            return new Client(client, mapping, r.getBoolean("product_active"));
        }, client.getId());
        if (registrations.size() != 1) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return registrations.getFirst();
    }

    Client requireCurrent(Mapping expected) {
        Client current = requireActiveProduct(expected.clientId());
        if (!current.mapping().equals(expected)) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        return current;
    }

    MiniApp app(Mapping mapping) {
        // 注册信息不能将数据库密码、KEK 等无关配置作为 AppSecret 发送给微信。
        if (!secretRefs.contains(mapping.secretRef())) throw unavailable();
        try {
            String secret = CredentialProperties.require(environment, mapping.secretRef());
            if (secret.isBlank()) throw unavailable();
            return new MiniApp(mapping.appId(), secret);
        } catch (IllegalStateException missing) {
            throw unavailable();
        }
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
