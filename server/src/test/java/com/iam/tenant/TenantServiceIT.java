package com.iam.tenant;

import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.common.BusinessException;
import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import com.iam.support.ContainerIntegrationTest;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.AuthStateService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

class TenantServiceIT extends ContainerIntegrationTest {
    @Autowired TenantService tenants;
    @Autowired TenantCodeService codes;
    @Autowired AccountPasswordEncoder encoder;
    @Autowired JdbcTemplate jdbc;
    @Autowired TransactionTemplate transaction;
    private UUID actor;

    @BeforeEach
    void enableSuperAdmin() {
        actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
    }

    @Test
    void commitsCompleteTenantAndReturnsIndependentCredentials() {
        String name = "🚀".repeat(100);
        var created = tenants.create(actor, name, "　ShJD ");
        var tenant = created.tenant();
        assertThat(tenant.tenantCode()).isEqualTo("shjd");
        assertThat(tenant.tenantName()).isEqualTo(name);
        assertThat(tenant.status()).isEqualTo("ACTIVE");
        assertThat(created.username()).isEqualTo("shjd_admin");
        assertThat(created.toString()).doesNotContain(created.initialPassword());
        AccountPasswordPolicy.TENANT_ADMIN.validate(created.initialPassword());
        String hash = jdbc.queryForObject("""
                SELECT a.password_hash FROM iam_tenant t
                JOIN iam_account_tenant m USING (tenant_id) JOIN iam_account a USING (account_id)
                WHERE t.tenant_id=? AND a.account_id=? AND t.tenant_name=? AND t.tenant_code='shjd'
                  AND a.username='shjd_admin' AND a.display_name=a.username AND a.must_change_password
                  AND a.account_type='TENANT_ADMIN' AND a.phone IS NULL AND a.platform_role IS NULL
                  AND m.iam_role='TENANT_ADMIN' AND m.removed_at IS NULL AND m.joined_at IS NOT NULL
                  AND t.status='ACTIVE' AND a.status='ACTIVE' AND m.status='ACTIVE'
                  AND t.tenant_version=1 AND a.account_token_version=1 AND m.membership_version=1
                """, String.class, tenant.tenantId(), created.accountId(), name);
        assertThat(encoder.matches(created.initialPassword(), hash)).isTrue();
        assertInitialOrganization(created);
        assertThat(jdbc.queryForList("""
                SELECT account_id FROM iam_account_tenant WHERE tenant_id=? AND iam_role='TENANT_ADMIN'
                """, UUID.class, tenant.tenantId())).containsExactly(created.accountId());
        UUID admin = jdbc.queryForObject("""
                INSERT INTO iam_account(phone, display_name, password_hash, account_type, platform_role)
                VALUES ('13812345678','管理员','hash','PERSONAL','PLATFORM_ADMIN') RETURNING account_id
                """, UUID.class);
        assertThatThrownBy(() -> tenants.create(admin, "乙", "shop02")).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(tenants.create(actor, "乙", "shop02").initialPassword()).isNotEqualTo(created.initialPassword());
        assertThatThrownBy(() -> tenants.create(actor, "重复", "SHJD")).hasMessage("RESOURCE_CONFLICT");
    }

    private void assertInitialOrganization(TenantService.Created created) {
        UUID tenantId = created.tenant().tenantId();
        // 不按 kind 过滤，额外的节点或任职也应使断言失败。
        assertThat(jdbc.queryForObject("""
                SELECT s.org_authz_version=1 AND s.org_directory_version=1 AND s.policy_revision=1
                    AND n.kind='HQ' AND n.name='总部' AND n.parent_id IS NULL AND n.status='ACTIVE'
                    AND n.revision=1 AND n.directory_version=1
                FROM iam_org_state s JOIN iam_org_node n USING (tenant_id)
                WHERE s.tenant_id=?
                """, Boolean.class, tenantId)).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT m.account_id=? AND m.iam_role='TENANT_ADMIN' AND a.account_type='TENANT_ADMIN'
                    AND m.join_invitation_id IS NULL
                    AND NOT EXISTS (SELECT FROM iam_member_node WHERE tenant_id=m.tenant_id)
                    AND NOT EXISTS (SELECT FROM iam_product_admin WHERE tenant_id=m.tenant_id)
                FROM iam_account_tenant m JOIN iam_account a USING (account_id)
                WHERE m.tenant_id=?
                """, Boolean.class, created.accountId(), tenantId)).isTrue();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"\t　\u00a0", "甲\0", "\ud800"})
    void rejectsInvalidNames(String name) {
        assertThatThrownBy(() -> tenants.create(actor, name, "valid")).hasMessage("INVALID_REQUEST");
    }

    @Test
    void rejectsLongName() {
        assertThatThrownBy(() -> tenants.create(actor, "甲".repeat(101), "valid")).hasMessage("INVALID_REQUEST");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ROOT ", "a", "1aa", "a-b", "Ａbc"})
    void rejectsInvalidCodesWithoutPrecheck(String code) {
        assertThatThrownBy(() -> tenants.create(actor, "甲", code)).hasMessage("INVALID_REQUEST");
    }

    @Test
    void refusesOuterTransactionAndUnauthorizedActors() {
        assertThatThrownBy(() -> transaction.execute(s -> tenants.create(actor, "甲", "outertx")))
                .isInstanceOf(IllegalTransactionStateException.class);
        UUID auditor = jdbc.queryForObject("""
                INSERT INTO iam_account(username, display_name, password_hash, account_type, platform_role)
                VALUES ('auditor','审计','hash','PLATFORM','PLATFORM_AUDITOR') RETURNING account_id
                """, UUID.class);
        assertThatThrownBy(() -> tenants.create(auditor, "甲", "deny")).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", actor);
        assertThatThrownBy(() -> tenants.create(actor, "甲", "deny")).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(codes.check("deny").available()).isTrue();
    }

    @Test
    void membershipFailureRollsBackBothInserts() {
        jdbc.execute("ALTER TABLE iam_account_tenant ADD CONSTRAINT fail_membership CHECK (false) NOT VALID");
        try {
            assertThatThrownBy(() -> tenants.create(actor, "甲", "rollback01"))
                    .isInstanceOf(DataIntegrityViolationException.class);
            assertThat(codes.check("rollback01").available()).isTrue();
        } finally {
            jdbc.execute("ALTER TABLE iam_account_tenant DROP CONSTRAINT fail_membership");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"iam_org_state", "iam_org_node"})
    void organizationFailureRollsBackCreationAndReleasesCode(String table) {
        String code = table.equals("iam_org_state") ? "failstate" : "failroot";
        jdbc.execute("ALTER TABLE " + table + " ADD CONSTRAINT fail_initialization CHECK (false) NOT VALID");
        try {
            assertThatThrownBy(() -> tenants.create(actor, "甲", code))
                    .isInstanceOf(DataIntegrityViolationException.class)
                    .hasStackTraceContaining("fail_initialization");
            // 两个唯一键均可用，任职、状态和节点也不能脱离租户单独提交。
            assertThat(codes.check(code).available()).isTrue();
        } finally {
            jdbc.execute("ALTER TABLE " + table + " DROP CONSTRAINT fail_initialization");
        }
        assertInitialOrganization(tenants.create(actor, "重试", code));
    }

    @Test
    void concurrentCreationCannotSeePartialTenantOrCreateTwoRoots() throws Exception {
        String input = " OrgRace ";
        String code = "orgrace";
        var preview = new TenantCodeService.Availability(code, "orgrace_admin", true);
        assertThat(codes.check(input)).isEqualTo(preview);
        try (var workers = Executors.newFixedThreadPool(2)) {
            var attempts = transaction.execute(status -> {
                // 在最后一步拦住总部写入，让另一连接在同一编码的唯一索引上等待。
                jdbc.execute("LOCK TABLE iam_org_node IN SHARE MODE");
                int blocker = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var first = workers.submit(() -> tenants.create(actor, "甲", input));
                int creator = awaitBlockedBy(blocker);
                assertThat(codes.check(code)).isEqualTo(preview);
                var second = workers.submit(() -> tenants.create(actor, "乙", code));
                awaitBlockedBy(creator);
                return List.of(first, second);
            });
            var winner = attempts.getFirst().get(10, TimeUnit.SECONDS);
            assertThatThrownBy(() -> attempts.getLast().get(10, TimeUnit.SECONDS))
                    .hasCauseInstanceOf(BusinessException.class).hasRootCauseMessage("RESOURCE_CONFLICT");
            assertThat(winner.tenant().tenantCode()).isEqualTo(code);
            assertThat(winner.username()).isEqualTo(preview.username());
            assertThat(codes.check(code).available()).isFalse();
            assertInitialOrganization(winner);
        }
    }

    private int awaitBlockedBy(int pid) {
        return await().until(() -> jdbc.queryForObject("""
                SELECT min(pid) FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))
                """, Integer.class, pid), Objects::nonNull);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void mapsConcurrentUniqueConflictAndKeepsDisabledReservation(boolean claimUsername) throws Exception {
        String code = claimUsername ? "userrace" : "coderace";
        assertThat(codes.check(code).available()).isTrue();
        var attempt = transaction.execute(status -> {
            if (claimUsername) {
                jdbc.update("""
                        INSERT INTO iam_account(username, display_name, password_hash, account_type, status)
                        VALUES (?, '原账号','hash','PLATFORM','DISABLED')
                        """, code + "_admin");
            } else {
                jdbc.update("INSERT INTO iam_tenant(tenant_code,tenant_name,status) VALUES (?, '原租户','DISABLED')", code);
            }
            // 未提交的占用对复查不可见，等创建事务阻塞在唯一索引上再提交。
            int pid = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
            var pending = CompletableFuture.supplyAsync(() -> tenants.create(actor, "甲", code));
            awaitBlockedBy(pid);
            return pending;
        });
        assertThatThrownBy(() -> attempt.get(10, TimeUnit.SECONDS))
                .hasCauseInstanceOf(BusinessException.class).hasRootCauseMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> tenants.create(actor, "重试", code)).hasMessage("RESOURCE_CONFLICT");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant WHERE tenant_code=?", Integer.class, code))
                .isEqualTo(claimUsername ? 0 : 1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE username=?", Integer.class, code + "_admin"))
                .isEqualTo(claimUsername ? 1 : 0);
    }

    @Test
    void renameAndToggleOnlyChangeTenantState(@Autowired StringRedisTemplate redis) {
        var created = tenants.create(actor, "原名", "toggle");
        UUID id = created.tenant().tenantId();
        var key = new AuthStateKey("iam:tenant:" + id);
        tenants.rename(actor, id, "新名");
        assertThat(jdbc.queryForObject("""
                SELECT tenant_name='新名' AND tenant_code='toggle' AND tenant_version=1
                FROM iam_tenant WHERE tenant_id=?
                """, Boolean.class, id)).isTrue();
        for (var status : TenantService.Status.values()) {
            // 重复提交同一状态不增加版本。
            tenants.setStatus(actor, id, status);
            assertThat(tenants.setStatus(actor, id, status)).isEqualTo(AuthStateService.Result.PUBLISHED);
            assertThat(redis.opsForValue().get(key.value())).isEqualTo(key.readSnapshot(jdbc));
        }
        assertThat(codes.check("toggle").available()).isFalse();
        assertThat(jdbc.queryForObject("SELECT tenant_version FROM iam_tenant WHERE tenant_id=?", Long.class, id))
                .isEqualTo(2L);
        tenants.setStatus(actor, id, TenantService.Status.ACTIVE);
        assertThat(redis.opsForValue().get(key.value())).isEqualTo(key.readSnapshot(jdbc));
        assertThat(jdbc.queryForObject("""
                SELECT t.status='ACTIVE' AND t.tenant_version=3 AND m.membership_version=1 AND a.account_token_version=1
                FROM iam_tenant t JOIN iam_account_tenant m USING(tenant_id) JOIN iam_account a USING(account_id)
                WHERE t.tenant_id=?
                """, Boolean.class, id)).isTrue();
    }

    @Test
    void rejectsInvalidManagementWithoutLeavingGuard() {
        var created = tenants.create(actor, "原名", "denychange");
        UUID id = created.tenant().tenantId();
        assertThatThrownBy(() -> tenants.rename(actor, id, "　")).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> tenants.rename(created.accountId(), id, "改名")).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> tenants.setStatus(created.accountId(), id, TenantService.Status.DISABLED))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> tenants.setStatus(actor, UUID.randomUUID(), TenantService.Status.ACTIVE))
                .hasMessage("NOT_FOUND");
        jdbc.update("UPDATE iam_tenant SET tenant_version=9007199254740991 WHERE tenant_id=?", id);
        assertThatThrownBy(() -> tenants.setStatus(actor, id, TenantService.Status.DISABLED))
                .hasMessage("RESOURCE_CONFLICT");
        assertThat(jdbc.queryForObject("""
                SELECT tenant_name='原名' AND status='ACTIVE' AND NOT EXISTS
                    (SELECT FROM iam_auth_state_guard WHERE state_key=?) FROM iam_tenant WHERE tenant_id=?
                """, Boolean.class, "iam:tenant:" + id, id)).isTrue();
    }
}
