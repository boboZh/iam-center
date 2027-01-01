package com.iam.support;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

// Both classes intentionally leave the same table and key behind, in either execution order.
class ContainerIsolationIT extends ContainerIntegrationTest {

    @Test
    void classStartsWithPrivateStorage(@Autowired JdbcTemplate jdbc, @Autowired StringRedisTemplate redis) {
        String database = jdbc.queryForObject("SELECT current_database()", String.class);
        assertThat(database).matches("iam_it_[0-9]+");
        jdbc.execute("CREATE TABLE iam_isolation_probe (id integer PRIMARY KEY)");
        assertThat(redis.opsForValue().setIfAbsent("iam:isolation:probe", database)).isTrue();
        assertThat(redis.opsForValue().get("iam:isolation:probe")).isEqualTo(database);
    }
}

class SecondContainerIsolationIT extends ContainerIsolationIT {
}
