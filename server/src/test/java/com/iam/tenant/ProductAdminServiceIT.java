package com.iam.tenant;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.common.BusinessException;
import com.iam.support.ContainerIntegrationTest;
import com.iam.tenant.MemberService.Actor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@TestPropertySource(properties = "iam.legacy.product-admin-enabled=true")
class ProductAdminServiceIT extends ContainerIntegrationTest {
    @MockitoSpyBean JdbcTemplate jdbc;
    @Autowired ProductAdminService service;
    @Autowired MemberService members;
    @Autowired TenantService tenants;

    private UUID platform, tenant, p, q, first, second, account;
    private Actor actor;
    private static int sequence;

    @BeforeEach
    void setup() {
        platform = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        actor = admin();
        tenant = actor.tenantId();
        p = product("P");
        q = product("Q");
        subscribe(tenant, p);
        subscribe(tenant, q);
        account = personal();
        first = join(tenant, account);
        second = join(tenant, personal());
    }

    private Actor admin() {
        String code = "company" + ++sequence;
        var created = tenants.create(platform, code, code);
        jdbc.update("UPDATE iam_account SET must_change_password=false WHERE account_id=?", created.accountId());
        var sid = jdbc.queryForObject("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,
                    audience,account_token_version,tenant_version,membership_version,idle_expires_at,absolute_expires_at)
                SELECT gen_random_uuid(),account_id,tenant_id,id,'iam-admin-web','WEB','IAM_ADMIN',1,1,1,
                    now()+interval '1 hour',now()+interval '2 hours'
                FROM iam_account_tenant WHERE account_id=? RETURNING session_id
                """, UUID.class, created.accountId());
        return new Actor(created.accountId(), created.tenant().tenantId(), sid);
    }

    private UUID personal() {
        return jdbc.queryForObject("""
                INSERT INTO iam_account(account_type,display_name,phone) VALUES ('PERSONAL','员工',?) RETURNING account_id
                """, UUID.class, "139" + String.format("%08d", ++sequence));
    }

    private UUID join(UUID company, UUID person) {
        return jdbc.queryForObject("INSERT INTO iam_account_tenant(tenant_id,account_id) VALUES (?,?) RETURNING id",
                UUID.class, company, person);
    }

    private UUID product(String code) {
        return jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES (?,?) RETURNING id",
                UUID.class, code + sequence, code);
    }

    private void subscribe(UUID company, UUID product) {
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,to_timestamp(0))",
                company, product);
    }

    private ProductAdminService.Roster save(long version, UUID... ids) {
        return service.replace(actor, p, version, List.of(ids));
    }

    private long count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Long.class, args);
    }

    @Test
    void protectionSeenAtRosterLockIsNotAnAdminScopeFailure() {
        var relation = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE account_id=?",
                UUID.class, actor.accountId());
        for (var key : List.of("iam:tenant:" + tenant, "iam:account:ver:" + actor.accountId(),
                "iam:membership:" + actor.accountId() + ":" + tenant + ":" + relation)) {
            jdbc.update("""
                    INSERT INTO iam_auth_state_guard(state_key,operation_id,existed_before)
                    VALUES (?,gen_random_uuid(),true)
                    """, key);
            try {
                assertThatThrownBy(() -> save(1, first)).hasMessage("AUTH_STATE_UNAVAILABLE");
            } finally {
                jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
            }
        }
        assertThatThrownBy(() -> service.replace(new Actor(account, tenant, actor.sid()), p, 1, List.of(first)))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(save(1).items()).isEmpty();
    }

    @Test
    void batchWritesKeepOneAuditPerRelationship() {
        var ids = new UUID[24];
        for (int i = 0; i < ids.length; i++) ids[i] = join(tenant, personal());
        org.mockito.Mockito.clearInvocations(jdbc);
        assertThat(save(1, ids).items()).hasSize(ids.length);
        assertThat(save(2).items()).isEmpty();
        // 每轮各一批授权和审计。只统计直接接收 SQL 及列表的重载。
        long batches = org.mockito.Mockito.mockingDetails(jdbc).getInvocations().stream()
                .filter(call -> call.getMethod().getName().equals("batchUpdate")
                        && call.getMethod().getParameterCount() == 2
                        && call.getMethod().getParameterTypes()[1] == List.class
                        && call.getArgument(0) instanceof String sql
                        && (sql.contains("iam_product_admin") || sql.contains("iam_audit_log")))
                .count();
        assertThat(batches).isEqualTo(4);
        assertThat(count("""
                SELECT count(*) FROM iam_audit_log WHERE tenant_id=? AND product_id=?
                  AND action='PRODUCT_ADMIN_REVOKE' AND before_version=2 AND after_version=3
                  AND summary='roster_version=3,reason=REVOKE'
                """, tenant, p)).isEqualTo(ids.length);
    }

    @Test
    void onlyRealChangesAdvanceVersionsAndAudit() {
        assertThat(save(1).items()).isEmpty();
        assertThat(save(1, first).rosterVersion()).isEqualTo(2);
        var both = save(2, first, second);
        assertThat(both.items()).extracting(ProductAdminService.Admin::adminVersion).containsExactly(2L, 2L);
        assertThat(save(3, second, first)).isEqualTo(both);
        assertThatThrownBy(() -> save(2, first, second)).hasMessage("RESOURCE_CONFLICT");
        assertThat(save(3).rosterVersion()).isEqualTo(4);
        assertThat(save(4, first).items().getFirst().adminVersion()).isEqualTo(4);
        assertThat(count("""
                SELECT count(*) FROM iam_audit_log WHERE tenant_id=? AND product_id=? AND actor_id=?
                AND target=membership_id::text AND after_version=before_version+1 AND result='SUCCESS'
                AND summary LIKE 'roster_version=%'
                """, tenant, p, actor.accountId())).isEqualTo(5);
        assertThat(count("SELECT entitlement_version FROM iam_tenant_subscription WHERE product_id=?", p)).isOne();
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_product_admin SET account_id=? WHERE membership_id=?",
                actor.accountId(), first)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void disabledRetainedUntilRevokedAndInvalidBatchIsAtomic() {
        save(1, first);
        members.update(actor, tenant, first, 1, new MemberService.Patch(false, null, MemberService.Status.DISABLED));
        assertThat(save(2, first, second).items()).extracting(ProductAdminService.Admin::membershipStatus)
                .containsExactlyInAnyOrder("DISABLED", "ACTIVE");
        assertThat(save(3, second).items()).hasSize(1);
        assertThatThrownBy(() -> save(4, first)).hasMessage("RESOURCE_CONFLICT");
        members.update(actor, tenant, first, 2, new MemberService.Patch(false, null, MemberService.Status.ACTIVE));
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
        assertThatThrownBy(() -> save(4, first)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> save(4, second, second)).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> save(4, UUID.randomUUID())).hasMessage("RESOURCE_CONFLICT");
        assertThat(save(4, second).rosterVersion()).isEqualTo(4);
        jdbc.update("UPDATE iam_product_admin SET admin_version=9007199254740991 WHERE membership_id=?", second);
        assertThatThrownBy(() -> save(4)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.remove(actor, tenant, second, 1)).hasMessage("RESOURCE_CONFLICT");
        assertThat(count("SELECT count(*) FROM iam_auth_state_guard WHERE state_key LIKE ?", "%" + second)).isZero();
    }

    @Test
    void removalIncludesClosedProductsAndCannotCarryOverToNewMembership() {
        var other = admin();
        subscribe(other.tenantId(), p);
        UUID across = join(other.tenantId(), account);
        service.replace(other, p, 1, List.of(across));
        assertThatThrownBy(() -> save(1, across)).hasMessage("RESOURCE_CONFLICT");
        save(1, first, second);
        service.replace(actor, q, 1, List.of(first));
        members.update(actor, tenant, first, 1, new MemberService.Patch(false, null, MemberService.Status.DISABLED));
        members.update(actor, tenant, first, 2, new MemberService.Patch(false, null, MemberService.Status.ACTIVE));
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE product_id=?", q);
        assertThatThrownBy(() -> service.replace(actor, q, 2, List.of())).hasMessage("PRODUCT_NOT_SUBSCRIBED");
        members.remove(actor, tenant, first, 3);
        assertThat(count("""
                SELECT count(*) FROM iam_product_admin WHERE membership_id=? AND revoked_by=?
                AND revoked_at IS NOT NULL AND admin_version=3
                """, first, actor.accountId())).isEqualTo(2);
        assertThat(count("""
                SELECT count(*) FROM iam_audit_log WHERE membership_id=? AND subject_account_id=?
                AND action='PRODUCT_ADMIN_REVOKE' AND summary='roster_version=3,reason=REMOVE'
                """, first, account)).isEqualTo(2);
        assertThat(save(3, second).items().getFirst().adminVersion()).isEqualTo(2);
        assertThat(service.replace(other, p, 2, List.of(across)).items()).hasSize(1);
        jdbc.update("UPDATE iam_tenant_subscription SET status='ACTIVE' WHERE product_id=?", q);
        var rejoined = join(tenant, account);
        assertThat(service.replace(actor, q, 3, List.of()).items()).isEmpty();
        assertThatThrownBy(() -> save(3, first)).hasMessage("RESOURCE_CONFLICT");
        assertThat(service.replace(actor, q, 3, List.of(rejoined)).items().getFirst().adminVersion()).isEqualTo(2);
    }

    @Test
    void auditFailureRollsBackReplacementAndRemoval() {
        save(1, first);
        service.replace(actor, q, 1, List.of(first));
        jdbc.execute("ALTER TABLE iam_audit_log ADD CONSTRAINT reject_revoke CHECK (action<>'PRODUCT_ADMIN_REVOKE') NOT VALID");
        try {
            assertThatThrownBy(() -> save(2, second)).isInstanceOf(DataIntegrityViolationException.class);
            assertThat(save(2, first).rosterVersion()).isEqualTo(2);
            assertThatThrownBy(() -> members.remove(actor, tenant, first, 1)).isInstanceOf(DataIntegrityViolationException.class);
            assertThat(count("SELECT membership_version FROM iam_account_tenant WHERE id=? AND status='ACTIVE'", first)).isOne();
            assertThat(count("SELECT count(*) FROM iam_product_admin WHERE membership_id=? AND revoked_at IS NULL", first)).isEqualTo(2);
            assertThat(count("SELECT count(*) FROM iam_tenant_subscription WHERE tenant_id=? AND roster_version=2", tenant)).isEqualTo(2);
            assertThat(count("SELECT count(*) FROM iam_audit_log WHERE tenant_id=? AND product_id IS NOT NULL", tenant)).isEqualTo(2);
        } finally {
            jdbc.execute("ALTER TABLE iam_audit_log DROP CONSTRAINT reject_revoke");
        }
    }

    @Test
    void concurrentAssignmentNeverSurvivesRemoval() throws Exception {
        var start = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var assignment = pool.submit(() -> {
                start.await(5, TimeUnit.SECONDS);
                try {
                    save(1, first);
                    return "GRANTED";
                } catch (BusinessException ex) {
                    return ex.getMessage();
                }
            });
            start.await(5, TimeUnit.SECONDS);
            members.remove(actor, tenant, first, 1);
            assertThat(assignment.get(10, TimeUnit.SECONDS)).isIn("GRANTED", "RESOURCE_CONFLICT", "AUTH_STATE_UNAVAILABLE");
        }
        assertThat(count("SELECT count(*) FROM iam_product_admin WHERE membership_id=? AND revoked_at IS NULL", first)).isZero();
        assertThat(count("SELECT membership_version FROM iam_account_tenant WHERE id=? AND status='REMOVED'", first)).isEqualTo(2);
    }
}
