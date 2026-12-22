package com.iam.product;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;

import static com.iam.product.ProductService.Status.*;
import static org.assertj.core.api.Assertions.*;

class ProductServiceIT extends ContainerIntegrationTest {
    @Autowired ProductService products;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    UUID actor;

    @BeforeEach
    void authorize() {
        actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
    }

    @Test
    void catalogue() {
        var product = products.create(actor, "CAT_1", "目录");
        assertThat(product.status()).isEqualTo(ACTIVE);
        assertThat(products.list(actor, 1, 1, "cat_").items()).containsExactly(product);
        products.update(actor, product.productId(), "目录更名", DISABLED);
        assertThat(products.list(actor, 1, 10, "更名").items()).containsExactly(
                new ProductService.Product(product.productId(), "CAT_1", "目录更名", DISABLED));
        assertThatThrownBy(() -> products.create(actor, "CAT_1", "重复")).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> products.create(actor, "IAM_ADMIN", "管理")).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> products.create(actor, "BAD", "　")).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> products.update(UUID.randomUUID(), product.productId(), null, ACTIVE))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> products.update(actor, UUID.randomUUID(), null, DISABLED)).hasMessage("NOT_FOUND");
        assertThatThrownBy(() -> products.list(actor, 1, 101, null)).isInstanceOf(BusinessException.class);
    }

    @Test
    void toggleProtectsAllTenantsWithoutReopeningCancelledSubscriptions() {
        UUID id = products.create(actor, "ALL_T", "产品").productId();
        String first = subscribe(id, "ta", "ACTIVE");
        String second = subscribe(id, "tb", "DISABLED");
        products.update(actor, id, null, DISABLED);
        assertThat(redis.opsForValue().get(first)).contains("DISABLED");
        products.update(actor, id, "改名", DISABLED);
        products.update(actor, id, null, ACTIVE);
        assertThat(redis.opsForValue().get(first)).contains("ACTIVE");
        assertThat(redis.opsForValue().get(second)).contains("DISABLED");
        assertThat(jdbc.queryForList("SELECT entitlement_version FROM iam_tenant_subscription WHERE product_id=?",
                Long.class, id)).containsExactly(3L, 3L);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Integer.class)).isZero();
    }

    @Test
    void exhaustedVersionRejectsWholePatch() {
        UUID id = products.create(actor, "MAX_V", "原名").productId();
        subscribe(id, "tc", "ACTIVE");
        jdbc.update("UPDATE iam_tenant_subscription SET entitlement_version=9007199254740991 WHERE product_id=?", id);
        assertThatThrownBy(() -> products.update(actor, id, "改名", DISABLED)).hasMessage("RESOURCE_CONFLICT");
        assertThat(products.list(actor, 1, 10, "MAX_V").items().getFirst().productName()).isEqualTo("原名");
    }

    private String subscribe(UUID id, String code, String status) {
        UUID tenant = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code, tenant_name) VALUES (?, '测试') RETURNING tenant_id
                """, UUID.class, code);
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id, product_id, status, starts_at)
                VALUES (?, ?, ?, to_timestamp(0))
                """, tenant, id, status);
        return "iam:entitlement:" + tenant + ":ALL_T";
    }
}
