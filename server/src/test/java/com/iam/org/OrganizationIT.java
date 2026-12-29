package com.iam.org;

import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import com.iam.tenant.TenantService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OrganizationIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired TransactionTemplate transaction;
    @Autowired TenantService tenants;
    @Autowired OrganizationInitializer initializer;
    private UUID actor;

    @BeforeEach
    void enablePlatformAdmin() {
        actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
    }

    @Test
    void installsAfterV17AndCreatesOneActiveHeadquarters() {
        assertThat(jdbc.queryForList("""
                SELECT version FROM flyway_schema_history
                WHERE success AND version IN ('17','18') ORDER BY installed_rank
                """, String.class)).containsExactly("17", "18");
        UUID tenant = create("org01");
        UUID root = root(tenant);
        assertThat(jdbc.queryForObject("""
                SELECT org_authz_version=1 AND org_directory_version=1 AND policy_revision=1
                    AND n.name='总部' AND n.status='ACTIVE' AND n.parent_id IS NULL
                    AND n.revision=1 AND n.directory_version=1
                FROM iam_org_state JOIN iam_org_node n USING(tenant_id) WHERE tenant_id=?
                """, Boolean.class, tenant)).isTrue();
        assertThatThrownBy(() -> initializer.createRoot(tenant))
                .isInstanceOf(IllegalTransactionStateException.class);
        reject("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','重复')", tenant);
        reject("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", root);
        reject("UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?", root);
        reject("DELETE FROM iam_org_node WHERE id=?", root);
    }

    @Test
    void rootFailureRollsBackTenantAdminMembershipAndState() {
        int states = jdbc.queryForObject("SELECT count(*) FROM iam_org_state", Integer.class);
        jdbc.execute("ALTER TABLE iam_org_node ADD CONSTRAINT fail_root CHECK (kind<>'HQ') NOT VALID");
        try {
            assertThatThrownBy(() -> create("org02")).isInstanceOf(DataIntegrityViolationException.class);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_org_state", Integer.class)).isEqualTo(states);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_tenant WHERE tenant_code='org02'",
                    Integer.class)).isZero();
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE username='org02_admin'",
                    Integer.class)).isZero();
        } finally {
            jdbc.execute("ALTER TABLE iam_org_node DROP CONSTRAINT fail_root");
        }
        assertThat(root(create("org02"))).isNotNull();
    }

    @Test
    void enforcesTreeAndStoreIdentityAndPreservesHistory() {
        UUID tenant = create("org03");
        UUID root = root(tenant);
        UUID east = node(tenant, root, "REGION");
        UUID branch = node(tenant, east, "AREA");
        UUID shop = shop(tenant, branch, "Hz01");
        UUID other = create("org04");
        assertThat(shop(other, root(other), "hz01")).isNotEqualTo(shop);
        assertThatThrownBy(() -> shop(tenant, root, "hz01")).isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> shop(tenant, root, " hz02 ")).isInstanceOf(DataIntegrityViolationException.class);
        reject("UPDATE iam_org_node SET parent_id=? WHERE id=?", branch, east);
        reject("UPDATE iam_org_node SET parent_id=? WHERE id=?", root(other), east);
        reject("UPDATE iam_org_node SET parent_id=? WHERE id=?", shop, branch);
        reject("UPDATE iam_org_node SET kind='REGION' WHERE id=?", shop);
        reject("UPDATE iam_store SET lifecycle_stage=NULL WHERE store_id=?", shop);
        reject("UPDATE iam_store SET lifecycle_stage='ACTIVE' WHERE store_id=?", shop);
        jdbc.update("""
                UPDATE iam_store SET address='东区', lifecycle_stage='RAMP_UP',
                planned_opening_date='2027-03-31',actual_opening_date='2027-03-01' WHERE store_id=?
                """, shop);
        jdbc.update("""
                UPDATE iam_store SET address=NULL, lifecycle_stage='REGULAR',
                planned_opening_date=NULL,actual_opening_date=NULL WHERE store_id=?
                """, shop);
        assertThat(jdbc.queryForObject("""
                SELECT address IS NULL AND planned_opening_date IS NULL AND actual_opening_date IS NULL
                    AND lifecycle_stage='REGULAR' FROM iam_store WHERE store_id=?
                """, Boolean.class, shop)).isTrue();
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", east);
        assertThatThrownBy(() -> node(tenant, branch, "DEPARTMENT")).isInstanceOf(DataIntegrityViolationException.class);
        jdbc.update("UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?", shop);
        reject("UPDATE iam_org_node SET status='ACTIVE' WHERE id=?", shop);
        reject("UPDATE iam_store SET address='修改' WHERE store_id=?", shop);
        reject("DELETE FROM iam_store WHERE store_id=?", shop);
        reject("DELETE FROM iam_org_node WHERE id=?", shop);
    }

    @Test
    void storeCannotCommitWithoutDetails() {
        UUID tenant = create("org05");
        reject("INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (?,?,'STORE','遗漏')",
                tenant, root(tenant));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_org_node WHERE tenant_id=?",
                Integer.class, tenant)).isOne();
    }

    @Test
    void membershipSupportsIndependentRelationsAndRejectsCrossTenantLinks() {
        UUID tenant = create("org06");
        UUID other = create("org07");
        UUID member = jdbc.queryForObject("""
                WITH person AS (
                  INSERT INTO iam_account(phone,display_name,account_type)
                  VALUES ('13000000001','员工','PERSONAL') RETURNING account_id
                )
                INSERT INTO iam_account_tenant(account_id,tenant_id) SELECT account_id,? FROM person RETURNING id
                """, UUID.class, tenant);
        UUID east = node(tenant, root(tenant), "REGION");
        UUID west = node(tenant, root(tenant), "REGION");
        String add = "INSERT INTO iam_member_node(tenant_id,membership_id,node_id,relation) VALUES (?,?,?,?)";
        for (String relation : new String[] {"BELONG", "MANAGE"}) {
            jdbc.update(add, tenant, member, east, relation);
            jdbc.update(add, tenant, member, west, relation);
            reject(add, tenant, member, east, relation);
            reject(add, other, member, root(other), relation);
            reject(add, tenant, member, root(other), relation);
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_member_node WHERE membership_id=?",
                Integer.class, member)).isEqualTo(4);
    }

    private UUID create(String code) {
        return tenants.create(actor, "联验企业", code).tenant().tenantId();
    }

    private UUID root(UUID tenant) {
        return jdbc.queryForObject("SELECT id FROM iam_org_node WHERE tenant_id=? AND kind='HQ'", UUID.class, tenant);
    }

    private UUID node(UUID tenant, UUID parent, String kind) {
        return jdbc.queryForObject("""
                INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (?,?,?,'同名') RETURNING id
                """, UUID.class, tenant, parent, kind);
    }

    private UUID shop(UUID tenant, UUID parent, String code) {
        return transaction.execute(status -> {
            UUID id = node(tenant, parent, "STORE");
            jdbc.update("""
                    INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage)
                    VALUES (?,?,?,'PREPARING')
                    """, tenant, id, code);
            return id;
        });
    }

    private void reject(String sql, Object... args) {
        assertThatThrownBy(() -> jdbc.update(sql, args)).isInstanceOf(DataIntegrityViolationException.class);
    }
}
