package com.iam.infrastructure;

import java.util.Map;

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
import static org.assertj.core.api.Assertions.assertThat;

class InfrastructureIT extends ContainerIntegrationTest {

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
