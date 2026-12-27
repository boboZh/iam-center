package com.iam.infrastructure;

import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.support.ContainerIntegrationTest;
import com.iam.token.AuthStateService;
import com.iam.token.GuardOperations;
import com.iam.token.OutboxOperations;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.skyscreamer.jsonassert.JSONAssert;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static com.iam.support.Memberships.stateKey;
import static org.assertj.core.api.Assertions.*;

class AuthStateIT extends ContainerIntegrationTest {
    @Autowired AuthStateTransactions transactions;
    @Autowired AuthStateService service;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired HikariDataSource pool;

    @Test
    void delayedRefillCannotRestoreStateAfterProtectionKeyIsLost() {
        var key = tenant();
        var cache = new AuthStateCache(redis);
        assertThat(cache.fillMissing(key, () -> {
            var stale = key.readUnguardedSnapshot(jdbc);
            assertThat(stale).isPresent();
            UUID operation = UUID.randomUUID();
            jdbc.update("INSERT INTO iam_auth_state_guard(state_key, operation_id) VALUES (?, ?)",
                    key.value(), operation);
            cache.prepareBlock(operation);
            assertThat(cache.block(key.value(), operation)).isTrue();
            assertThat(redis.delete(key.value())).isTrue();
            return stale;
        })).isFalse();
        assertThat(redis.hasKey(key.value())).isFalse();
    }

    @Test
    void missingStateRefillsWithTtlButNeverBypassesProtection() {
        var key = tenant();
        assertThat(service.refillMissing(key)).isTrue();
        assertThat(redis.getExpire(key.value())).isBetween(604790L, 604800L);
        assertThat(service.refillMissing(key)).isFalse();

        UUID operation = UUID.randomUUID();
        new AuthStateCache(redis).prepareBlock(operation);
        assertThat(new AuthStateCache(redis).block(key.value(), operation)).isTrue();
        assertThat(service.refillMissing(key)).isFalse();
        assertThat(redis.getExpire(key.value())).isEqualTo(-1);
        assertThat(redis.opsForValue().get(key.value())).contains(operation.toString());

        jdbc.update("INSERT INTO iam_auth_state_guard(state_key, operation_id) VALUES (?, ?)",
                key.value(), operation);
        redis.delete(key.value());
        assertThat(service.refillMissing(key)).isFalse();
        assertThat(redis.hasKey(key.value())).isFalse();
    }

    @Test
    void sortedLocksExcludeOnlyOverlappingKeysAndReleaseOnRollback() {
        try (var executor = Executors.newSingleThreadExecutor()) {
            assertThatThrownBy(() -> transactions.execute(List.of("b", "a", "a"), ordered -> {
                assertThat(ordered).containsExactly("a", "b");
                var probe = executor.submit(() -> {
                    transactions.execute(List.of("c"), ignored -> {
                        for (String key : ordered) {
                            assertThat(jdbc.queryForObject(
                                    "SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))",
                                    Boolean.class, key)).isFalse();
                        }
                    });
                });
                assertThatCode(() -> probe.get(5, TimeUnit.SECONDS)).doesNotThrowAnyException();
                throw new IllegalArgumentException("rollback");
            })).isInstanceOf(IllegalArgumentException.class);
            assertThatCode(() -> executor.submit(() -> transactions.execute(List.of("a", "b"),
                    ignored -> {})).get(5, TimeUnit.SECONDS)).doesNotThrowAnyException();
        }
    }

    @Test
    void rejectsOuterTransactionAndInvalidKeysBeforeGuard() {
        var key = tenant();
        transactions.execute(List.of("outer"), ignored ->
                assertThatIllegalStateException().isThrownBy(() -> change(key, () -> {})));
        assertThatIllegalArgumentException().isThrownBy(() -> new AuthStateKey("iam:session:state:" + UUID.randomUUID()));
        assertThatIllegalArgumentException().isThrownBy(() -> service.change(List.of(key),
                () -> { throw new IllegalArgumentException(); }, () -> fail("unexpected mutation")));
        assertRows(key, 0, 0);
    }

    @Test
    void redisRunsWithoutCheckedOutConnectionAndSeesCommittedData() {
        var key = tenant();
        redis.opsForValue().set(key.value(), "{}", Duration.ofMinutes(1));
        var checks = new AtomicInteger();
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean block(String name, UUID operation) {
                assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isZero();
                assertRows(key, 1, 0);
                return super.block(name, operation);
            }

            @Override
            public boolean release(String name, UUID operation, String snapshot) {
                assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isZero();
                assertRows(key, 1, 1);
                assertThat(redis.getExpire(name)).isEqualTo(-1);
                assertThat(redis.opsForValue().get(name)).contains("BLOCKED", operation.toString());
                return super.release(name, operation, snapshot);
            }
        };
        var result = new AuthStateService(transactions, jdbc, cache).change(List.of(key, key),
                checks::incrementAndGet, () -> disable(key));
        assertThat(result).isEqualTo(AuthStateService.Result.PUBLISHED);
        assertThat(checks).hasValue(2);
        assertThat(redis.opsForValue().get(key.value())).contains("DISABLED", "version", "2");
        assertThat(redis.getExpire(key.value())).isPositive();
        assertRows(key, 0, 0);
    }

    @Test
    void publishesAllGuardedKeysInOneChange() throws Exception {
        var tenant = tenant();
        UUID tenantId = UUID.fromString(tenant.value().substring("iam:tenant:".length()));
        UUID accountId = jdbc.queryForObject("SELECT account_id FROM iam_account LIMIT 1", UUID.class);
        UUID productId = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_account_tenant(account_id, tenant_id) VALUES (?, ?)", accountId, tenantId);
        jdbc.update("INSERT INTO iam_product(id, product_code, product_name) VALUES (?, 'FORM', 'test')", productId);
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id, product_id, starts_at)
                VALUES (?, ?, to_timestamp(4102444800))
                """, tenantId, productId);
        var subscription = new AuthStateKey("iam:entitlement:" + tenantId + ":FORM");
        var keys = List.of(tenant, subscription, new AuthStateKey("iam:account:ver:" + accountId),
                new AuthStateKey(stateKey(jdbc, accountId, tenantId)));
        assertThat(service.change(keys, () -> {}, () -> {
            for (var key : keys) {
                assertRows(key, 1, 0);
            }
        })).isEqualTo(AuthStateService.Result.PUBLISHED);
        for (var key : keys) {
            assertRows(key, 0, 0);
            assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE", "version");
        }
        JSONAssert.assertEquals("""
                {"status":"ACTIVE","version":1,"startsAt":4102444800,"expiresAt":null}
                """, redis.opsForValue().get(subscription.value()), true);
    }

    @ParameterizedTest
    @CsvSource({
            "ACTIVE,   ACTIVE,   4102444800, 4102448400, ACTIVE",
            "ACTIVE,   ACTIVE,   0,          3600,       ACTIVE",
            "ACTIVE,   DISABLED, 4102444800, 4102448400, DISABLED",
            "DISABLED, ACTIVE,   4102444800, 4102448400, DISABLED"
    })
    void publishesSubscriptionWindowIndependentlyOfCurrentTime(
            String productStatus, String subscriptionStatus, long start, long end, String expectedStatus)
            throws Exception {
        UUID tenantId = UUID.fromString(tenant().value().substring("iam:tenant:".length()));
        UUID productId = UUID.randomUUID();
        String code = "P" + productId.toString().substring(0, 8).toUpperCase();
        jdbc.update("""
                INSERT INTO iam_product(id, product_code, product_name, status)
                VALUES (?, ?, 'test', ?::iam_status)
                """, productId, code, productStatus);
        var key = new AuthStateKey("iam:entitlement:" + tenantId + ":" + code);
        redis.opsForValue().set(key.value(), """
                {"status":"ACTIVE","version":6,"startsAt":0,"expiresAt":null}
                """, Duration.ofDays(7));

        var result = service.change(List.of(key), () -> {}, () -> {
            UUID operation = jdbc.queryForObject("SELECT operation_id FROM iam_auth_state_guard WHERE state_key=?",
                    UUID.class, key.value());
            assertThatCode(() -> JSONAssert.assertEquals("""
                    {"status":"BLOCKED","operationId":"%s"}
                    """.formatted(operation), redis.opsForValue().get(key.value()), true)).doesNotThrowAnyException();
            assertThat(redis.getExpire(key.value())).isEqualTo(-1);
            jdbc.update("""
                    INSERT INTO iam_tenant_subscription(tenant_id, product_id, status, entitlement_version,
                                                        starts_at, expires_at)
                    VALUES (?, ?, ?::iam_status, 7, to_timestamp(?), to_timestamp(?))
                    """, tenantId, productId, subscriptionStatus, start, end);
        });

        assertThat(result).isEqualTo(AuthStateService.Result.PUBLISHED);
        JSONAssert.assertEquals("""
                {"status":"%s","version":7,"startsAt":%d,"expiresAt":%d}
                """.formatted(expectedStatus, start, end), redis.opsForValue().get(key.value()), true);
        assertThat(redis.getExpire(key.value())).isPositive();
    }

    private Runnable rejectOnRecheck(BusinessException rejection) {
        var checks = new AtomicInteger();
        return () -> {
            if (checks.incrementAndGet() == 2) {
                throw rejection;
            }
        };
    }

    @ParameterizedTest
    @EnumSource(value = ErrorCode.class, names = {"FORBIDDEN_ADMIN_SCOPE", "ACCESS_DENIED", "RESOURCE_CONFLICT"})
    void rejectedRecheckRestoresEveryExistingKeyAndReturnsOriginalError(ErrorCode code) {
        var first = tenant();
        var second = tenant();
        var rejection = new BusinessException(code);
        assertThatThrownBy(() -> service.change(List.of(first, second), rejectOnRecheck(rejection),
                () -> fail("rejected operation must not mutate"))).isSameAs(rejection);
        for (var key : List.of(first, second)) {
            assertRows(key, 0, 0);
            assertThat(key.readSnapshot(jdbc)).contains("ACTIVE");
            assertThat(redis.opsForValue().get(key.value())).isEqualTo(key.readSnapshot(jdbc));
            assertThat(redis.getExpire(key.value())).isPositive();
        }
    }

    @Test
    void oldMemberKeysAndMismatchedTriplesCannotResolve() {
        UUID tenantId = UUID.fromString(tenant().value().substring("iam:tenant:".length()));
        UUID account = addMember(tenantId, "13810000004", "MEMBER");
        assertThatThrownBy(() -> new AuthStateKey("iam:membership:" + account + ":" + tenantId))
                .isInstanceOf(IllegalArgumentException.class);
        var wrong = AuthStateKey.membership(account, tenantId, UUID.randomUUID());
        assertThat(wrong.readUnguardedSnapshot(jdbc)).isEmpty();
        assertThat(AuthStateKey.readSnapshots(jdbc, List.of(wrong))).isEmpty();
    }

    @Test
    void actorDemotedBetweenChecksDoesNotBlockTargetMembership() {
        UUID tenantId = UUID.fromString(tenant().value().substring("iam:tenant:".length()));
        UUID actor = addMember(tenantId, "13810000001", "TENANT_ADMIN");
        addMember(tenantId, "13810000002", "TENANT_ADMIN");
        UUID target = addMember(tenantId, "13810000003", "MEMBER");
        var actorKey = new AuthStateKey(stateKey(jdbc, actor, tenantId));
        var targetKey = new AuthStateKey(stateKey(jdbc, target, tenantId));

        // 在目标已保护、第二次校验尚未开始时，独立提交操作者的降级。
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean block(String name, UUID operation) {
                boolean blocked = super.block(name, operation);
                assertThat(service.change(List.of(actorKey), () -> {}, () -> jdbc.update("""
                        UPDATE iam_account_tenant SET iam_role='MEMBER', membership_version=membership_version+1
                        WHERE account_id=? AND tenant_id=?
                        """, actor, tenantId))).isEqualTo(AuthStateService.Result.PUBLISHED);
                return blocked;
            }
        };
        Runnable validate = () -> {
            String role = jdbc.queryForObject("""
                    SELECT iam_role FROM iam_account_tenant WHERE account_id=? AND tenant_id=? FOR UPDATE
                    """, String.class, actor, tenantId);
            if (!"TENANT_ADMIN".equals(role)) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
        };
        var isolated = new AuthStateService(transactions, jdbc, cache);
        assertThatThrownBy(() -> isolated.change(List.of(targetKey), validate, () -> fail("mutation")))
                .isInstanceOf(BusinessException.class).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertRows(actorKey, 0, 0);
        assertRows(targetKey, 0, 0);
        assertThat(redis.opsForValue().get(actorKey.value())).isEqualTo(actorKey.readSnapshot(jdbc)).contains("2");
        assertThat(redis.opsForValue().get(targetKey.value())).isEqualTo(targetKey.readSnapshot(jdbc)).contains("ACTIVE", "1");
    }

    private UUID addMember(UUID tenantId, String phone, String role) {
        UUID accountId = jdbc.queryForObject("""
                INSERT INTO iam_account(phone, display_name, password_hash, account_type)
                VALUES (?, 'test', 'test', 'PERSONAL') RETURNING account_id
                """, UUID.class, phone);
        jdbc.update("INSERT INTO iam_account_tenant(account_id, tenant_id, iam_role) VALUES (?, ?, ?)",
                accountId, tenantId, role);
        return accountId;
    }

    @Test
    void rejectedRecheckRollsBackAccidentalValidationWrites() {
        var key = tenant();
        var checks = new AtomicInteger();
        var rejection = new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        assertThatThrownBy(() -> service.change(List.of(key), () -> {
            if (checks.incrementAndGet() == 2) {
                disable(key);
                throw rejection;
            }
        }, () -> fail("mutation"))).isSameAs(rejection);
        assertThat(key.readSnapshot(jdbc)).contains("ACTIVE");
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
        assertRows(key, 0, 0);
    }

    @Test
    void failedReleaseAfterRejectionCanBeRetriedWithoutMutation(@Autowired OutboxOperations outbox) {
        var key = tenant();
        var rejection = new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean release(String name, UUID operation, String snapshot) {
                assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isFalse();
                assertRows(key, 1, 1);
                throw new RedisConnectionFailureException("unavailable");
            }
        };
        var isolated = new AuthStateService(transactions, jdbc, cache);
        assertThatThrownBy(() -> isolated.change(List.of(key), rejectOnRecheck(rejection),
                () -> fail("mutation"))).isSameAs(rejection);
        assertRows(key, 1, 1);
        assertThat(redis.opsForValue().get(key.value())).contains("BLOCKED");
        outbox.retry(key.value());
        assertRows(key, 0, 0);
        assertThat(redis.opsForValue().get(key.value())).contains("ACTIVE");
    }

    @Test
    void rejectedCreationKeepsMissingKeyEligibleForManualRecovery(@Autowired GuardOperations guards) {
        var existing = tenant();
        var missing = new AuthStateKey("iam:tenant:" + UUID.randomUUID());
        var rejection = new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        assertThatThrownBy(() -> service.change(List.of(existing, missing), rejectOnRecheck(rejection),
                () -> fail("mutation"))).isSameAs(rejection);
        assertRows(existing, 0, 0);
        assertRows(missing, 1, 0);
        assertThat(redis.opsForValue().get(missing.value())).contains("BLOCKED");
        UUID operation = jdbc.queryForObject("""
                UPDATE iam_auth_state_guard SET created_at=now()-interval '6 minutes'
                WHERE state_key=? RETURNING operation_id
                """, UUID.class, missing.value());
        guards.recover(missing, operation);
        assertRows(missing, 0, 0);
        assertThat(redis.hasKey(missing.value())).isFalse();
    }

    @Test
    void unavailableStateAndMutationConflictRemainProtected() {
        var key = tenant();
        var unavailable = new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        assertThatThrownBy(() -> service.change(List.of(key), rejectOnRecheck(unavailable),
                () -> fail("mutation"))).isSameAs(unavailable);
        assertRows(key, 1, 0);
        assertThat(redis.opsForValue().get(key.value())).contains("BLOCKED");

        var other = tenant();
        var conflict = new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        assertThatThrownBy(() -> change(other, () -> {
            disable(other);
            throw conflict;
        })).isSameAs(conflict);
        assertRows(other, 1, 0);
        assertThat(other.readSnapshot(jdbc)).contains("ACTIVE");
        assertThat(redis.opsForValue().get(other.value())).contains("BLOCKED");
    }

    @Test
    void failedMutationRollsBackButKeepsDurableProtection() {
        var key = tenant();
        assertThatIllegalArgumentException().isThrownBy(() -> change(key, () -> {
            disable(key);
            throw new IllegalArgumentException();
        }));
        assertThat(key.readSnapshot(jdbc)).contains("ACTIVE");
        assertRows(key, 1, 0);
        assertThat(redis.opsForValue().get(key.value())).contains("BLOCKED");
        assertThatThrownBy(() -> change(key, () -> fail("unexpected mutation")))
                .isInstanceOf(BusinessException.class);
    }

    @Test
    void foreignRedisProtectionStopsMutation() {
        var key = tenant();
        String foreign = blocked();
        redis.opsForValue().set(key.value(), foreign);
        assertThatThrownBy(() -> change(key, () -> fail("unexpected mutation")))
                .isInstanceOf(BusinessException.class);
        assertThat(redis.opsForValue().get(key.value())).isEqualTo(foreign);
        assertRows(key, 1, 0);
    }

    @Test
    void rechecksGuardOwnershipAfterRedisIo() {
        var key = tenant();
        UUID replacement = UUID.randomUUID();
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean block(String name, UUID operation) {
                boolean result = super.block(name, operation);
                jdbc.update("UPDATE iam_auth_state_guard SET operation_id=? WHERE state_key=?", replacement, name);
                return result;
            }
        };
        var isolated = new AuthStateService(transactions, jdbc, cache);
        assertThatThrownBy(() -> isolated.change(List.of(key), () -> {}, () -> fail("unexpected mutation")))
                .isInstanceOf(BusinessException.class);
        assertRows(key, 1, 0);
        assertThat(jdbc.queryForObject("SELECT operation_id FROM iam_auth_state_guard WHERE state_key=?",
                UUID.class, key.value())).isEqualTo(replacement);
    }

    @Test
    void latePublisherCannotReleaseAnotherOperation() {
        var key = tenant();
        String foreign = blocked();
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean release(String name, UUID operation, String snapshot) {
                redis.opsForValue().set(name, foreign);
                return super.release(name, operation, snapshot);
            }
        };
        assertThat(new AuthStateService(transactions, jdbc, cache)
                .change(List.of(key), () -> {}, () -> disable(key)))
                .isEqualTo(AuthStateService.Result.COMMITTED_PENDING_PUBLICATION);
        assertThat(key.readSnapshot(jdbc)).contains("DISABLED");
        assertThat(redis.opsForValue().get(key.value())).isEqualTo(foreign);
        assertRows(key, 1, 1);
    }

    @Test
    void batchesSnapshotReadsAndCleansOnlySuccessfulKeys() {
        var first = tenant();
        var second = tenant();
        var failed = tenant();
        var missing = new AuthStateKey("iam:tenant:" + UUID.randomUUID());
        var beforePublication = new AtomicInteger();
        var reads = new AtomicInteger();
        var cleanupStatements = new AtomicInteger();
        var measured = new JdbcTemplate(pool) {
            @Override
            protected void applyStatementSettings(Statement statement) throws SQLException {
                super.applyStatementSettings(statement);
                if (!TransactionSynchronizationManager.isActualTransactionActive()) {
                    reads.incrementAndGet();
                } else if (reads.get() > 1) {
                    cleanupStatements.incrementAndGet();
                } else {
                    beforePublication.incrementAndGet();
                }
            }
        };
        var cache = new AuthStateCache(redis) {
            @Override
            public boolean release(String name, UUID operation, String snapshot) {
                assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isZero();
                if (name.equals(failed.value())) {
                    throw new RedisConnectionFailureException("unavailable");
                }
                return super.release(name, operation, snapshot);
            }
        };
        var result = new AuthStateService(transactions, measured, cache).change(
                List.of(first, second, failed, missing), () -> {}, () -> disable(second));
        assertThat(result).isEqualTo(AuthStateService.Result.COMMITTED_PENDING_PUBLICATION);
        assertThat(redis.opsForValue().get(first.value())).contains("ACTIVE");
        assertThat(redis.opsForValue().get(second.value())).contains("DISABLED");
        assertRows(first, 0, 0);
        assertRows(second, 0, 0);
        for (var key : List.of(failed, missing)) {
            assertThat(redis.opsForValue().get(key.value())).contains("BLOCKED");
            assertRows(key, 1, 1);
        }
        // 此 JdbcTemplate 仅计服务 SQL，不含事务组件取锁和业务回调。
        assertThat(beforePublication).hasValue(3);
        assertThat(reads).hasValue(2); // 保护许可登记后复核归属一次，发布快照一次
        assertThat(cleanupStatements).hasValue(2);
    }

    @Test
    void guardConflictRollsBackEntireSetBeforeRedis() {
        var free = tenant();
        var busy = tenant();
        var foreign = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key, operation_id) VALUES (?, ?)",
                busy.value(), foreign);
        assertThatThrownBy(() -> service.change(List.of(free, busy), () -> {}, () -> fail("mutation")))
                .isInstanceOf(BusinessException.class);
        assertRows(free, 0, 0);
        assertRows(busy, 1, 0);
        assertThat(jdbc.queryForObject("SELECT operation_id FROM iam_auth_state_guard WHERE state_key=?",
                UUID.class, busy.value())).isEqualTo(foreign);
        assertThat(redis.hasKey(free.value())).isFalse();
        assertThat(redis.hasKey(busy.value())).isFalse();
    }

    private String blocked() {
        return "{\"status\":\"BLOCKED\",\"operationId\":\"" + UUID.randomUUID() + "\"}";
    }

    private void change(AuthStateKey key, Runnable mutation) {
        service.change(List.of(key), () -> {}, mutation);
    }

    private AuthStateKey tenant() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_tenant(tenant_id, tenant_code, tenant_name) VALUES (?, ?, 'test')",
                id, "t" + id.toString().substring(0, 8));
        return new AuthStateKey("iam:tenant:" + id);
    }

    private void disable(AuthStateKey key) {
        jdbc.update("UPDATE iam_tenant SET status='DISABLED', tenant_version=2 WHERE tenant_id=?",
                UUID.fromString(key.value().substring("iam:tenant:".length())));
    }

    private void assertRows(AuthStateKey key, int guards, int outbox) {
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",
                Integer.class, key.value())).isEqualTo(guards);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE state_key=?",
                Integer.class, key.value())).isEqualTo(outbox);
    }
}
