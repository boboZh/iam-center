package com.iam.infrastructure;

import java.util.List;
import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import com.iam.token.AuthStateService;
import com.iam.token.OutboxOperations;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class OutboxOperationsIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired MeterRegistry meters;
    @Autowired AuthStateTransactions transactions;
    @Autowired AuthStateService service;
    @Autowired OutboxOperations outbox;
    final UUID id = UUID.randomUUID();
    final AuthStateKey key = new AuthStateKey("iam:tenant:" + id);

    @BeforeEach
    void setup() {
        jdbc.update("DELETE FROM iam_auth_state_outbox");
        jdbc.update("DELETE FROM iam_auth_state_guard");
        jdbc.update("INSERT INTO iam_tenant(tenant_id,tenant_code,tenant_name) VALUES (?,?,'test')",
                id, "t" + id.toString().substring(0, 8));
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void backsOffCapsAndRetainsDeadLetterUntilManualRetry(CapturedOutput output) {
        var broken = new AuthStateCache(redis) {
            @Override
            public boolean release(String name, UUID operation, String snapshot) {
                return false;
            }
        };
        var writer = new AuthStateService(transactions, jdbc, broken);
        assertThat(writer.change(List.of(key), () -> {}, () -> jdbc.update(
                "UPDATE iam_tenant SET tenant_version=2 WHERE tenant_id=?", id)))
                .isEqualTo(AuthStateService.Result.COMMITTED_PENDING_PUBLICATION);
        String blocked = redis.opsForValue().get(key.value());
        assertThat(blocked).contains("BLOCKED");
        redis.opsForValue().set(key.value(), blocked.replace(outbox.list(1, 1).items().getFirst().guard_id().toString(),
                UUID.randomUUID().toString()));
        jdbc.update("UPDATE iam_auth_state_outbox SET created_at=now()-interval '2 minutes'");
        outbox.scan();
        assertThat(output.getAll()).contains("outboxBacklog=1 deadLetters=0");
        for (int i = 0; i < 12; i++) {
            due();
            outbox.retryDue();
            var item = outbox.list(1, 1).items().getFirst();
            assertThat(item.retry_count()).isEqualTo(i + 1);
            assertThat(item.last_error()).isEqualTo("RESOURCE_CONFLICT");
            assertThat(jdbc.queryForObject("SELECT round(extract(epoch FROM next_retry_at-updated_at)) "
                    + "FROM iam_auth_state_outbox", Integer.class)).isEqualTo(Math.min(300, 1 << i));
            outbox.retryDue();
            assertThat(outbox.list(1, 1).items().getFirst().retry_count()).isEqualTo(i + 1);
        }
        outbox.scan();
        assertThat(output.getAll()).contains("outboxBacklog=1 deadLetters=1");
        var dead = meters.get("iam.auth.state.outbox.dead.letters").gauge();
        assertThat(dead.value()).isOne();
        redis.delete(key.value());
        due();
        outbox.retryDue();
        assertThat(redis.hasKey(key.value())).isFalse();
        outbox.retry(key.value());
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE").contains("2");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
        outbox.scan();
        assertThat(dead.value()).isZero();
        assertThat(meters.get("iam.auth.state.outbox.backlog").gauge().value()).isZero();
    }

    @Test
    void redisScriptFailureIsSanitizedAndDoesNotBlockOtherKeys() {
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", key.value());
        redis.opsForValue().set(key.value(), "malformed-sensitive-value");
        String account = jdbc.queryForObject("SELECT 'iam:account:ver:' || account_id FROM iam_account LIMIT 1",
                String.class);
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", account);
        outbox.retryDue();
        var page = outbox.list(1, 10);
        assertThat(page.total()).isOne();
        assertThat(page.items().getFirst().last_error()).isEqualTo("AUTH_STATE_UNAVAILABLE");
        assertThat(redis.opsForValue().get(account)).contains("ACTIVE");
        redis.delete(key.value());
        due();
        outbox.retryDue();
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertThat(outbox.list(1, 10).total()).isZero();
    }

    @Test
    void foreignDatabaseGuardSurvivesEvenWhenRedisIsEmpty() {
        UUID owner = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key.value(), owner);
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key,guard_id) VALUES (?,?)", key.value(), UUID.randomUUID());
        outbox.retryDue();
        assertThat(outbox.list(1, 1).items().getFirst().last_error()).isEqualTo("RESOURCE_CONFLICT");
        assertThat(redis.hasKey(key.value())).isFalse();
        assertThat(jdbc.queryForObject("SELECT operation_id FROM iam_auth_state_guard", UUID.class)).isEqualTo(owner);
    }

    @Test
    void staleCompletionCannotRemoveReplacement() {
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", key.value());
        var replacing = new AuthStateCache(redis) {
            @Override
            public boolean republish(AuthStateKey state, java.util.function.Supplier<String> read) {
                boolean published = super.republish(state, read);
                jdbc.update("UPDATE iam_auth_state_outbox SET updated_at=clock_timestamp(), "
                        + "next_retry_at=now()+interval '1 hour' WHERE state_key=?", state.value());
                return published;
            }
        };
        new OutboxOperations(jdbc, transactions, replacing, service, new SimpleMeterRegistry(), 12, 100, 60).retryDue();
        assertThat(outbox.list(1, 1).total()).isOne();
        due();
        outbox.retryDue();
        assertThat(outbox.list(1, 1).total()).isZero();
    }

    private void due() {
        jdbc.update("UPDATE iam_auth_state_outbox SET next_retry_at=now()");
    }
}
