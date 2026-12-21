package com.iam.infrastructure;

import java.util.Collection;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

@Component
public class AuthStateTransactions {
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;

    public AuthStateTransactions(JdbcTemplate jdbc, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        this.transaction = new TransactionTemplate(manager);
    }

    /** 只接收数据库工作。返回时事务和连接均已释放，调用方才能执行网络 IO。 */
    public void execute(Collection<String> stateKeys, Consumer<List<String>> work) {
        executeWithResult(stateKeys, ordered -> {
            work.accept(ordered);
            return null;
        });
    }

    public <T> T executeWithResult(Collection<String> stateKeys, Function<List<String>, T> work) {
        requireOutsideTransaction();
        Assert.notEmpty(stateKeys, "Missing state keys");
        stateKeys.forEach(key -> Assert.hasText(key, "Invalid state key"));
        List<String> ordered = stateKeys.stream().distinct().sorted().toList();
        return transaction.execute(status -> {
            // 按 Java 已排序的数组顺序取锁，避免数据库排序规则改变锁序。
            jdbc.query("""
                    SELECT pg_advisory_xact_lock(hashtextextended(k.name, 0))
                    FROM unnest(?::text[]) WITH ORDINALITY AS k(name, position)
                    ORDER BY k.position
                    """, row -> {}, new SqlArrayValue("text", ordered.toArray()));
            T result = work.apply(ordered);
            // A participating transaction can mark the shared transaction rollback-only.
            Assert.state(!status.isRollbackOnly(), "Auth state transaction marked for rollback");
            return result;
        });
    }

    public static void requireOutsideTransaction() {
        Assert.state(!TransactionSynchronizationManager.isActualTransactionActive()
                        && !TransactionSynchronizationManager.isSynchronizationActive(),
                "Auth state synchronization requires a non-transactional caller");
    }
}
