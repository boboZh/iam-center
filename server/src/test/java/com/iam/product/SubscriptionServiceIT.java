package com.iam.product;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService;
import com.iam.support.ContainerIntegrationTest;
import com.iam.tenant.TenantService;
import com.iam.token.AuthStateService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.spy;

class SubscriptionServiceIT extends ContainerIntegrationTest {
    @Autowired SubscriptionService subscriptions;
    @Autowired ProductService products;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired ObjectMapper mapper;
    UUID actor;
    UUID tenant;
    UUID product;
    String code;
    ObjectNode body;

    @BeforeEach
    void setup() {
        actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        tenant = tenant();
        code = "P" + tenant.toString().substring(0, 8).toUpperCase();
        product = products.create(actor, code, "测试产品").productId();
        body = mapper.createObjectNode().put("expected_version", 0)
                .put("status", "ACTIVE").put("starts_at", 0).putNull("expires_at");
    }

    @Test
    void listAfterConcurrentRename(@Autowired TransactionTemplate transaction, @Autowired AccountAccessService access,
                                   @Autowired AuthStateService states, @Autowired SecurityAudit audit,
                                   @Autowired TenantService tenants) {
        subscriptions.put(actor, tenant, product, body);
        var reader = spy(jdbc);
        // 在管理员校验与租户加锁之间提交改名，不能因旧快照导致序列化失败。
        doAnswer(call -> {
            CompletableFuture.runAsync(() -> tenants.rename(actor, tenant, "改名")).join();
            return call.callRealMethod();
        }).when(reader).queryForList(startsWith("SELECT tenant_id FROM iam_tenant "), eq(UUID.class), eq(tenant));
        var page = new SubscriptionService(reader, transaction, access, states, audit).list(actor, tenant, 2, 1);
        assertThat(page.total()).isOne();
        assertThat(page.items()).isEmpty();
        assertThat(jdbc.queryForObject("SELECT tenant_name FROM iam_tenant WHERE tenant_id=?", String.class, tenant))
                .isEqualTo("改名");
    }

    @Test
    void isolatedCancellationAndRenewal() throws Exception {
        UUID otherTenant = tenant();
        UUID otherProduct = products.create(actor, "OTHER", "其他").productId();
        var initial = subscriptions.put(actor, tenant, product, body);
        assertThat(subscriptions.list(actor, tenant, 1, 10).items()).containsExactly(initial.subscription());
        subscriptions.put(actor, otherTenant, product, body);
        subscriptions.put(actor, tenant, otherProduct, body);
        subscriptions.put(actor, tenant, product, body.put("expected_version", 1).put("status", "DISABLED"));
        var unchanged = subscriptions.put(actor, tenant, product, body.put("expected_version", 2));
        assertThat(unchanged.subscription().entitlementVersion()).isEqualTo(2);
        assertThat(unchanged.disabledNow()).isFalse();
        assertThat(snapshot(tenant, code).path("status").asText()).isEqualTo("DISABLED");
        assertThat(snapshot(tenant, code).path("version").asLong()).isEqualTo(2);
        assertThat(snapshot(tenant, "OTHER").path("version").asLong()).isOne();
        assertThat(snapshot(otherTenant, code).path("version").asLong()).isOne();
        var future = subscriptions.put(actor, tenant, product, body.put("status", "ACTIVE")
                .put("starts_at", 253402300798L).put("expires_at", 253402300799L));
        var state = snapshot(tenant, code);
        assertThat(state.path("version").asLong()).isEqualTo(3);
        assertThat(state.path("status").asText()).isEqualTo("ACTIVE");
        assertThat(state.path("startsAt").asLong()).isEqualTo(253402300798L);
        assertThat(state.path("expiresAt").asLong()).isEqualTo(253402300799L);
        assertThat(subscriptions.list(actor, tenant, 1, 10).items()).contains(future.subscription());
        subscriptions.put(actor, tenant, product, body.put("expected_version", 3).putNull("expires_at"));
        assertThat(snapshot(tenant, code).path("version").asLong()).isEqualTo(4);
    }

    @Test
    void concurrentFirstWritesCannotReplaceTheWinner() throws Exception {
        var start = new CyclicBarrier(2);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = workers.submit(() -> createAtBarrier(start, body.deepCopy().put("expires_at", 1000)));
            var second = workers.submit(() -> createAtBarrier(start, body.deepCopy().put("expires_at", 2000)));
            var a = first.get(10, TimeUnit.SECONDS);
            var b = second.get(10, TimeUnit.SECONDS);
            assertThat((a == null) != (b == null)).isTrue();
            var winner = a == null ? b : a;
            assertThat(winner.entitlementVersion()).isOne();
            assertThat(subscriptions.list(actor, tenant, 1, 10).items()).containsExactly(winner);
            assertThat(snapshot(tenant, code).path("expiresAt").asLong()).isEqualTo(winner.expiresAt());
            assertPublicationComplete();
        }
    }

    private SubscriptionService.Subscription createAtBarrier(CyclicBarrier start, ObjectNode request) throws Exception {
        start.await(5, TimeUnit.SECONDS);
        try {
            return subscriptions.put(actor, tenant, product, request).subscription();
        } catch (BusinessException ex) {
            assertThat(ex.code()).isEqualTo(ErrorCode.RESOURCE_CONFLICT);
            return null;
        }
    }

    @Test
    void requiresExactVersionEvenWhenTheValuesMatchAgain() throws Exception {
        conflict(body.deepCopy().put("expected_version", 1));
        var created = subscriptions.put(actor, tenant, product, body);
        assertThat(created.subscription().entitlementVersion()).isOne();
        conflict(body);
        var stale = body.deepCopy().put("expected_version", 1);
        var disabled = subscriptions.put(actor, tenant, product, stale.deepCopy().put("status", "DISABLED"));
        assertThat(disabled.disabledNow()).isTrue();
        assertThat(disabled.subscription().entitlementVersion()).isEqualTo(2);
        conflict(stale.deepCopy().put("expires_at", 1000));
        assertThat(subscriptions.list(actor, tenant, 1, 10).items()).containsExactly(disabled.subscription());
        assertThat(snapshot(tenant, code).path("status").asText()).isEqualTo("DISABLED");
        var restored = subscriptions.put(actor, tenant, product, body.put("expected_version", 2));
        conflict(stale);
        assertThat(restored.subscription().entitlementVersion()).isEqualTo(3);
        products.update(actor, product, null, ProductService.Status.DISABLED);
        products.update(actor, product, null, ProductService.Status.ACTIVE);
        conflict(stale.put("expected_version", 3).put("status", "DISABLED"));
        assertThat(subscriptions.list(actor, tenant, 1, 10).items().getFirst().entitlementVersion()).isEqualTo(5);
        assertThat(snapshot(tenant, code).path("version").asLong()).isEqualTo(5);
        assertThat(snapshot(tenant, code).path("status").asText()).isEqualTo("ACTIVE");
        assertPublicationComplete();
    }

    private void conflict(ObjectNode request) {
        assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, request)).hasMessage("RESOURCE_CONFLICT");
    }

    @Test
    void rechecksVersionInWriteTransactionAndPublishesTheWinningState(
            @Autowired TransactionTemplate transaction, @Autowired AccountAccessService access,
            @Autowired AuthStateService states, @Autowired SecurityAudit audit) throws Exception {
        subscriptions.put(actor, tenant, product, body);
        var guarded = spy(states);
        var validations = new AtomicInteger();
        doAnswer(call -> {
            Runnable validate = call.getArgument(1);
            return states.change(call.getArgument(0), () -> {
                if (validations.incrementAndGet() == 2) {
                    // 在准备完成后独立提交一次调期，验证写事务拒绝旧停用并按现值补偿。
                    CompletableFuture.runAsync(() -> jdbc.update("""
                            UPDATE iam_tenant_subscription SET expires_at=to_timestamp(1000), entitlement_version=2
                            WHERE tenant_id=? AND product_id=?
                            """, tenant, product)).join();
                }
                validate.run();
            }, call.getArgument(2));
        }).when(guarded).change(anyCollection(), any(), any());
        var writer = new SubscriptionService(jdbc, transaction, access, guarded, audit);
        body.put("expected_version", 1).put("status", "DISABLED");
        assertThatThrownBy(() -> writer.put(actor, tenant, product, body)).hasMessage("RESOURCE_CONFLICT");
        assertThat(validations.get()).isEqualTo(2);
        var state = snapshot(tenant, code);
        assertThat(state.path("version").asLong()).isEqualTo(2);
        assertThat(state.path("expiresAt").asLong()).isEqualTo(1000);
        assertThat(state.path("status").asText()).isEqualTo("ACTIVE");
        assertPublicationComplete();
    }

    private void assertPublicationComplete() {
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox", Integer.class)).isZero();
    }

    @Test
    void rejectsMissingOrInvalidVersionBeforeGuard() throws Exception {
        body.remove("expected_version");
        assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body)).hasMessage("INVALID_REQUEST");
        for (String invalid : new String[]{"null", "false", "-1", "0.0", "\"0\"", "9007199254740992", "18446744073709551616"}) {
            body.set("expected_version", mapper.readTree(invalid));
            assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body)).hasMessage("INVALID_REQUEST");
        }
        body.put("expected_version", 0).put("extra", 0);
        assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body)).hasMessage("INVALID_REQUEST");
        assertPublicationComplete();
        assertThat(subscriptions.list(actor, tenant, 1, 10).total()).isZero();
    }

    @Test
    void invalidWindowNeverCreatesGuard() throws Exception {
        for (String start : new String[]{"-1", "1.0", "\"1\"", "null", "253402300800", "1700000000000"}) {
            body.set("starts_at", mapper.readTree(start));
            assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body)).hasMessage("INVALID_REQUEST");
        }
        body.put("starts_at", 5).put("expires_at", 5);
        assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body)).hasMessage("INVALID_REQUEST");
        body.remove("expires_at");
        assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body)).hasMessage("INVALID_REQUEST");
        body.putNull("expires_at");
        assertThatThrownBy(() -> subscriptions.put(UUID.randomUUID(), tenant, product, body))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> subscriptions.put(actor, UUID.randomUUID(), product, body)).hasMessage("NOT_FOUND");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Integer.class)).isZero();
        assertThat(subscriptions.list(actor, tenant, 1, 10).total()).isZero();
    }

    @Test
    void disabledProductMasksNewSubscriptionAndMaxVersionIsIdempotent() throws Exception {
        products.update(actor, product, null, ProductService.Status.DISABLED);
        subscriptions.put(actor, tenant, product, body);
        assertThat(snapshot(tenant, code).path("status").asText()).isEqualTo("DISABLED");
        jdbc.update("UPDATE iam_tenant_subscription SET entitlement_version=9007199254740991 WHERE product_id=?", product);
        var same = subscriptions.put(actor, tenant, product, body.put("expected_version", 9007199254740991L));
        assertThat(same.subscription().entitlementVersion()).isEqualTo(9007199254740991L);
        assertThatThrownBy(() -> subscriptions.put(actor, tenant, product, body.put("starts_at", 1)))
                .hasMessage("RESOURCE_CONFLICT");
        assertThat(snapshot(tenant, code).path("version").asLong()).isEqualTo(9007199254740991L);
    }

    private com.fasterxml.jackson.databind.JsonNode snapshot(UUID id, String productCode) throws Exception {
        return mapper.readTree(redis.opsForValue().get("iam:entitlement:" + id + ":" + productCode));
    }

    private UUID tenant() {
        return jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code, tenant_name) VALUES (?, '测试') RETURNING tenant_id
                """, UUID.class, "t" + UUID.randomUUID().toString().substring(0, 8));
    }

    @Test
    void reactivationPreservesRowAndRosterWithoutAssigningAnyone() {
        subscriptions.put(actor, tenant, product, body);
        UUID id = jdbc.queryForObject("""
                UPDATE iam_tenant_subscription SET roster_version=5 WHERE tenant_id=? AND product_id=? RETURNING id
                """, UUID.class, tenant, product);
        subscriptions.put(actor, tenant, product, body.put("expected_version", 1).put("status", "DISABLED"));
        subscriptions.put(actor, tenant, product, body.put("expected_version", 2).put("status", "ACTIVE"));
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant_subscription WHERE id=? AND roster_version=5 AND entitlement_version=3
                """, Integer.class, id)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_product_admin WHERE tenant_id=?", Integer.class, tenant)).isZero();
    }
}
