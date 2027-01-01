package com.iam.support;

import java.security.SecureRandom;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Base64;

import com.iam.identity.AccountPasswordPolicy;
import org.junit.jupiter.api.parallel.Isolated;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;

// Do not let concurrently executing test classes share a cached Spring context.
@Isolated
@DirtiesContext
@SpringBootTest(properties = "iam.outbox.retry-delay=PT1H", webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
public abstract class ContainerIntegrationTest {

    protected static final String IAM_BOOTSTRAP_ADMIN_PASSWORD = AccountPasswordPolicy.PLATFORM.generate();
    protected static final String IAM_ADMIN_BFF_CLIENT_SECRET = randomCredential();
    protected static final String IAM_WECHAT_KEK = randomCredential();
    protected static final String IAM_JWK_KEK = randomCredential();

    // One disposable pair per test JVM. No cross-run reuse or host database access.
    private static final int REDIS_DATABASES = 1024;
    protected static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16");
    private static final GenericContainer<?> redis = new GenericContainer<>("redis:7")
            .withExposedPorts(6379)
            .withCommand("redis-server", "--databases", Integer.toString(REDIS_DATABASES));
    private static int nextDatabase = 1; // Keep Redis DB 0 unused, including for peer applications.

    private static synchronized int allocateDatabase() throws SQLException {
        if (nextDatabase >= REDIS_DATABASES) {
            throw new IllegalStateException("No unused Redis test database remains in this JVM");
        }
        if (nextDatabase == 1) {
            // The JUnit Testcontainers extension would stop static containers after each class.
            // Testcontainers' resource reaper also cleans up if this JVM exits abnormally.
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    redis.stop();
                } finally {
                    postgres.stop();
                }
            }, "iam-test-containers"));
            postgres.start();
            redis.start();
        }
        int id = nextDatabase++;
        try (var connection = DriverManager.getConnection(
                postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
             var statement = connection.createStatement()) {
            statement.execute("CREATE DATABASE iam_it_" + id + " TEMPLATE template0");
        }
        return id;
    }

    private static String randomCredential() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    @DynamicPropertySource
    static void connections(DynamicPropertyRegistry registry) throws SQLException {
        // Allocate once per Spring context, never inside a lazily evaluated supplier.
        int database = allocateDatabase();
        String url = postgres.getJdbcUrl();
        String jdbcUrl = url.substring(0, url.lastIndexOf('/') + 1) + "iam_it_" + database;
        registry.add("IAM_BOOTSTRAP_ADMIN_PASSWORD", () -> IAM_BOOTSTRAP_ADMIN_PASSWORD);
        registry.add("IAM_ADMIN_BFF_CLIENT_SECRET", () -> IAM_ADMIN_BFF_CLIENT_SECRET);
        registry.add("IAM_WECHAT_KEK", () -> IAM_WECHAT_KEK);
        registry.add("IAM_JWK_KEK", () -> IAM_JWK_KEK);
        registry.add("IAM_ADMIN_BFF_REDIRECT_URI", () -> "https://admin.iam.test:8443/bff/admin/callback");
        registry.add("spring.datasource.url", () -> jdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.data.redis.database", () -> database);
        registry.add("spring.data.redis.host", redis::getHost);
        registry.add("spring.data.redis.port", redis::getFirstMappedPort);
        registry.add("spring.data.redis.username", () -> "");
        registry.add("spring.data.redis.password", () -> "");
    }
}
