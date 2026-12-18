package com.iam.infrastructure;

import java.util.Map;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Select;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@DirtiesContext
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class InfrastructureIT {

    @Container
    static final PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16");

    @Container
    static final GenericContainer<?> redis = new GenericContainer<>("redis:7").withExposedPorts(6379);

    @DynamicPropertySource
    static void connections(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.data.redis.host", redis::getHost);
        registry.add("spring.data.redis.port", redis::getFirstMappedPort);
        registry.add("spring.data.redis.username", () -> "");
        registry.add("spring.data.redis.password", () -> "");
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
    void onlyHealthIsPublic(@Autowired TestRestTemplate http) {
        assertThat(http.getForObject("/actuator/health", Map.class)).isEqualTo(Map.of("status", "UP"));
        for (String path : new String[]{"/actuator/metrics", "/v3/api-docs"}) {
            assertThat(http.getForEntity(path, Map.class).getStatusCode()).as(path)
                    .isEqualTo(HttpStatus.UNAUTHORIZED);
        }
    }
}
