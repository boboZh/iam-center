package com.iam.infrastructure;

import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults;
import com.iam.infrastructure.command.CommandResults.Outcome;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CommandResultIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired CommandResults commands;
    @Autowired PlatformTransactionManager manager;
    private final UUID key = UUID.randomUUID();
    private final AtomicInteger writes = new AtomicInteger();

    @Test
    void migrationAndReceiptScope() {
        assertThat(jdbc.queryForObject("SELECT script FROM flyway_schema_history WHERE success AND version='19'",
                String.class)).isEqualTo("V19__command_audit.sql");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM information_schema.columns WHERE table_name='iam_audit_log'
                  AND column_name IN ('before_state','after_state','affected_summary') AND data_type='jsonb'
                """, Integer.class)).isEqualTo(3);
        assertThat(jdbc.queryForObject("SELECT pg_get_indexdef('command_age'::regclass)", String.class))
                .endsWith("iam_command_result USING btree (created_at)");
        var created = run("one", "/a", "content");
        assertThat(created.replay()).isFalse();
        assertThat(run("one", "/a", "content")).isEqualTo(new Outcome(created.receipt(), true));
        assertThatThrownBy(() -> run("one", "/a", "different")).isInstanceOf(CommandConflict.class)
                .hasMessage("REQUEST_CONFLICT");
        assertThat(run("two", "/a", "content").receipt()).isNotEqualTo(created.receipt());
        assertThat(run("one", "/b", "content").receipt()).isNotEqualTo(created.receipt());
        assertThat(writes.get()).isEqualTo(3);
        assertThat(jdbc.queryForList("SELECT body_digest FROM iam_command_result WHERE request_key=?", String.class, key))
                .allMatch(s -> s.matches("[0-9a-f]{64}"));
    }

    @Test
    void expiredKeyCanBeReclaimedBeforeCleanupAndCleanupLeavesNewResultsAlone() {
        run("one", "/a", "content");
        run("two", "/a", "content");
        jdbc.update("UPDATE iam_command_result SET created_at=now()-interval '23 hours' WHERE request_key=?", key);
        assertThat(run("one", "/a", "content").replay()).isTrue();
        jdbc.update("UPDATE iam_command_result SET created_at=now()-interval '24 hours' WHERE request_key=?", key);
        assertThat(run("one", "/a", "replacement").replay()).isFalse();
        commands.expire();
        assertThat(run("one", "/a", "replacement").replay()).isTrue();
        assertThat(run("two", "/a", "content").replay()).isFalse();
    }

    @Test
    void rollbackDoesNotConsumeKey() {
        new TransactionTemplate(manager).executeWithoutResult(tx -> {
            run("one", "/a", "content");
            tx.setRollbackOnly();
        });
        assertThat(run("one", "/a", "replacement").replay()).isFalse();
    }

    @Test
    void concurrentIdenticalCommandsReturnOneResource() throws Exception {
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var one = pool.submit(() -> { start.await(); return run("one", "/a", "same"); });
            var two = pool.submit(() -> { start.await(); return run("one", "/a", "same"); });
            start.countDown();
            var result = one.get(10, TimeUnit.SECONDS);
            assertThat(two.get(10, TimeUnit.SECONDS)).isEqualTo(new Outcome(result.receipt(), !result.replay()));
            assertThat(writes.get()).isOne();
        }
    }

    private Outcome run(String principal, String operation, String body) {
        return new TransactionTemplate(manager).execute(tx -> commands.execute(principal, operation, key,
                body.getBytes(StandardCharsets.UTF_8), () -> {
                    writes.incrementAndGet();
                    return new Receipt(UUID.randomUUID(), 1);
                }));
    }
}
