package com.iam.infrastructure;

import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.tenant.TenantCodeService;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
class TenantMigrationIT extends ContainerIntegrationTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private TenantCodeService codes;

    @Test
    void checksBothNamesAndRechecksBeforeCreation() {
        assertThat(codes.check(" SHjd ")).isEqualTo(new TenantCodeService.Availability("shjd", "shjd_admin", true));
        jdbc.update("""
                INSERT INTO iam_account (username, display_name, password_hash, account_type)
                VALUES ('shjd_admin', '已有账号', 'hash', 'PLATFORM')
                """);
        assertThat(codes.check("SHJD").available()).isFalse();
        assertThatThrownBy(() -> codes.requireAvailable("shjd"))
                .isInstanceOfSatisfying(BusinessException.class,
                        error -> assertThat(error.code()).isEqualTo(ErrorCode.RESOURCE_CONFLICT));
    }

    private void insert(String code, String name) {
        jdbc.update("INSERT INTO iam_tenant (tenant_code, tenant_name) VALUES (?, ?)", code, name);
    }

    @Test
    void newTenantGetsDefaults() {
        insert("shop01", "门店");
        var tenant = jdbc.queryForMap("SELECT * FROM iam_tenant WHERE tenant_code = 'shop01'");
        assertThat(tenant.get("tenant_id")).isInstanceOf(UUID.class);
        assertThat(tenant).containsEntry("status", "ACTIVE").containsEntry("tenant_version", 1L);
        assertThat(tenant.get("created_at")).isNotNull();
        assertThat(tenant.get("updated_at")).isNotNull();
    }

    @Test
    void tenantCodeIsUnique() {
        insert("shop", "一店");
        assertThatThrownBy(() -> insert("shop", "二店")).isInstanceOf(DuplicateKeyException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "a", "Shop", "1shop", "shop-01", "shop_01", "shop ", "a12345678901234567890",
            "admin", "system", "platform", "iam", "root"})
    void rejectsInvalidCode(String code) {
        assertThatThrownBy(() -> insert(code, "门店")).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    void onlyOneConcurrentInsertCanClaimAnAvailableCode() throws Exception {
        var ready = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> tryClaimCode(ready, "Race01"));
            var second = pool.submit(() -> tryClaimCode(ready, "race01"));
            assertThat(first.get()).isNotEqualTo(second.get());
        } finally {
            jdbc.update("DELETE FROM iam_tenant WHERE tenant_code = 'race01'");
        }
    }

    private boolean tryClaimCode(CyclicBarrier ready, String input) throws Exception {
        var candidate = codes.requireAvailable(input);
        ready.await(10, TimeUnit.SECONDS);
        try {
            insert(candidate.tenantCode(), "并发测试");
            return true;
        } catch (DuplicateKeyException conflict) {
            return false;
        }
    }

    @Test
    void disabledTenantStillOwnsItsCode() {
        insert("shop", "门店");
        jdbc.update("UPDATE iam_tenant SET status = 'DISABLED' WHERE tenant_code = 'shop'");
        assertThat(codes.check("SHOP").available()).isFalse();
        assertThatThrownBy(() -> insert("shop", "新门店")).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void rejectsBlankName() {
        assertThatThrownBy(() -> insert("shop", " \t ")).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void rejectsChangingCodeToAnotherValidCode() {
        insert("shop", "门店");
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_tenant SET tenant_code = 'other' WHERE tenant_code = 'shop'"))
                .isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining("tenant_code is immutable");
    }

    @Test
    void correctingNamePreservesVersion() {
        insert("shop", "门店");
        var tenant = jdbc.queryForMap("""
                UPDATE iam_tenant SET tenant_name = '新名称'
                WHERE tenant_code = 'shop'
                RETURNING tenant_name, tenant_version
                """);
        assertThat(tenant).containsEntry("tenant_name", "新名称").containsEntry("tenant_version", 1L);
    }
}
