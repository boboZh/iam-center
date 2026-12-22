package com.iam.infrastructure;

import java.time.Duration;
import java.util.Map;
import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.actuate.health.HealthEndpoint;
import org.springframework.boot.actuate.health.Status;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;

import static org.awaitility.Awaitility.await;
import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = {"iam.outbox.retry-delay=PT0.2S", "iam.issuer="})
class InfrastructureIT extends ContainerIntegrationTest {

    @Test
    void missingIssuerDoesNotTrustRequestHost(@Autowired TestRestTemplate http) {
        for (String path : new String[]{"/.well-known/openid-configuration", "/.well-known/jwks.json"}) {
            var response = http.getForEntity(path, Map.class);
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
            assertThat(response.getBody().get("code")).isEqualTo("AUTH_STATE_UNAVAILABLE");
        }
    }

    @Test
    void scheduledRetryRestoresMissingCacheAndClearsOnlyCommittedGuard(
            @Autowired JdbcTemplate jdbc, @Autowired StringRedisTemplate redis) {
        String key = jdbc.queryForObject("SELECT 'iam:account:ver:' || account_id FROM iam_account LIMIT 1", String.class);
        UUID operation = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, operation);
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key,guard_id) VALUES (?,?)", key, operation);
        await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
            assertThat(redis.opsForValue().get(key)).contains("ACTIVE");
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE state_key=?",
                    Long.class, key)).isZero();
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                    Long.class, key)).isZero();
        });
    }

    @Mapper
    interface MigrationMapper {
        @Select("SELECT count(*) FROM flyway_schema_history WHERE NOT success")
        int failedMigrations();
    }

    @Test
    void myBatisCanReadFlywayHistory(@Autowired MigrationMapper mapper) {
        assertThat(mapper.failedMigrations()).isZero();
    }

    @Test
    void redisRoundTrip(@Autowired StringRedisTemplate redisTemplate) {
        var values = redisTemplate.opsForValue();
        values.set("iam:probe", "ok");
        assertThat(values.get("iam:probe")).isEqualTo("ok");
    }

    @Test
    void dependencyHealthIsUp(@Autowired HealthEndpoint health) {
        for (String component : new String[]{"db", "redis"}) {
            var result = health.healthForPath(component);
            assertThat(result).as(component).isNotNull();
            assertThat(result.getStatus()).as(component).isEqualTo(Status.UP);
        }
    }

    @Test
    void onlyHealthIsPublic(@Autowired TestRestTemplate http) {
        var response = http.getForEntity("/actuator/health", Map.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isEqualTo(Map.of("status", "UP"));
        for (String path : new String[]{"/actuator/metrics", "/v3/api-docs"}) {
            assertThat(http.getForEntity(path, Map.class).getStatusCode()).as(path)
                    .isEqualTo(HttpStatus.UNAUTHORIZED);
        }
    }
}
