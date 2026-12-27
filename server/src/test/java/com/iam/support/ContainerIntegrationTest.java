package com.iam.support;

import java.security.SecureRandom;
import java.util.Base64;

import com.iam.identity.AccountPasswordPolicy;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

@Testcontainers
// Each subclass restarts the containers and gets new mapped ports.
@DirtiesContext
@SpringBootTest(properties = "iam.outbox.retry-delay=PT1H", webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
public abstract class ContainerIntegrationTest {

    protected static final String IAM_BOOTSTRAP_ADMIN_PASSWORD = AccountPasswordPolicy.PLATFORM.generate();
    protected static final String IAM_ADMIN_BFF_CLIENT_SECRET = randomCredential();
    protected static final String IAM_WECHAT_KEK = randomCredential();
    protected static final String IAM_JWK_KEK = randomCredential();

    @Container
    protected static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16");

    @Container
    private static final GenericContainer<?> redis = new GenericContainer<>("redis:7").withExposedPorts(6379);

    private static String randomCredential() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @DynamicPropertySource
    static void connections(DynamicPropertyRegistry registry) {
        registry.add("IAM_BOOTSTRAP_ADMIN_PASSWORD", () -> IAM_BOOTSTRAP_ADMIN_PASSWORD);
        registry.add("IAM_ADMIN_BFF_CLIENT_SECRET", () -> IAM_ADMIN_BFF_CLIENT_SECRET);
        registry.add("IAM_WECHAT_KEK", () -> IAM_WECHAT_KEK);
        registry.add("IAM_JWK_KEK", () -> IAM_JWK_KEK);
        registry.add("IAM_ADMIN_BFF_REDIRECT_URI", () -> "https://admin.iam.test:8443/bff/admin/callback");
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.data.redis.host", redis::getHost);
        registry.add("spring.data.redis.port", redis::getFirstMappedPort);
        registry.add("spring.data.redis.username", () -> "");
        registry.add("spring.data.redis.password", () -> "");
    }
}
