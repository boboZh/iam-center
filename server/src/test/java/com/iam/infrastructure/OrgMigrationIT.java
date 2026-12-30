package com.iam.infrastructure;

import java.sql.SQLException;
import java.time.LocalDate;
import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
class OrgMigrationIT extends ContainerIntegrationTest {

    private static final String INSERT_NODE = """
            INSERT INTO iam_org_node(tenant_id, parent_id, kind, name) VALUES (?, ?, ?, ?)
            """;
    private static final String INSERT_STORE = """
            INSERT INTO iam_store(tenant_id, store_id, store_code, lifecycle_stage) VALUES (?, ?, ?, ?)
            """;
    private static final String BIND = """
            INSERT INTO iam_member_node(tenant_id, membership_id, node_id, relation) VALUES (?, ?, ?, ?)
            """;

    @Autowired
    private JdbcTemplate jdbc;

    private UUID tenant;
    private UUID root;
    private UUID other;
    private UUID otherRoot;

    @BeforeEach
    void createTrees() {
        tenant = tenant("orgone");
        root = node(tenant, null, "HQ", "总部");
        other = tenant("orgtwo");
        otherRoot = node(other, null, "HQ", "总部");
    }

    @Test
    void fullFlywayChainInstallsTenantScopedIndexes() {
        assertThat(jdbc.queryForList("""
                SELECT version::int FROM flyway_schema_history
                WHERE success AND version::int <= 18 ORDER BY installed_rank
                """, Integer.class)).containsExactly(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18);
        assertThat(jdbc.queryForObject("SELECT script FROM flyway_schema_history WHERE version='18'",
                String.class)).isEqualTo("V18__org_foundation.sql");
        assertIndex("org_directory_delta", "iam_org_node", "tenant_id, directory_version, id");
        assertIndex("org_children", "iam_org_node", "tenant_id, parent_id, name, id");
        assertIndex("member_node_reverse", "iam_member_node", "tenant_id, node_id, relation, membership_id");
    }

    @Test
    void directoryChangesDoNotAdvanceAuthorizationOrPreviewVersions() {
        assertThat(versions(tenant)).containsExactly(1L, 1L, 1L);
        jdbc.update("UPDATE iam_org_state SET org_directory_version=2 WHERE tenant_id=?", tenant);
        assertThat(versions(tenant)).containsExactly(1L, 2L, 1L);
        jdbc.update("UPDATE iam_org_state SET org_authz_version=3, policy_revision=4 WHERE tenant_id=?", tenant);
        assertThat(versions(tenant)).containsExactly(3L, 2L, 4L);
        assertThat(versions(other)).containsExactly(1L, 1L, 1L);
        rejects("23514", "UPDATE iam_org_state SET org_authz_version=0 WHERE tenant_id=?", tenant);
        rejects("23514", "UPDATE iam_org_state SET policy_revision=9007199254740992 WHERE tenant_id=?", tenant);
        rejects("23502", "UPDATE iam_org_state SET org_directory_version=NULL WHERE tenant_id=?", tenant);
    }

    @Test
    void headquartersIsTheOnlyRootAndAlwaysActive() {
        rejects("23505", INSERT_NODE, tenant, null, "HQ", "第二总部");
        rejects("23514", INSERT_NODE, tenant, null, "REGION", "无上级");
        rejects("23514", INSERT_NODE, tenant, root, "HQ", "下级总部");
        rejects("23514", "UPDATE iam_org_node SET status='DISABLED' WHERE id=?", root);
        rejects("23514", "UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?", root);
        rejects("23514", "UPDATE iam_org_node SET parent_id=? WHERE id=?", otherRoot, root);
        rejects("23514", "DELETE FROM iam_org_node WHERE id=?", root);
    }

    @Test
    void movingBranchesCannotCrossTenantsCreateCyclesOrUseStoreParents() {
        UUID east = node(tenant, root, "REGION", "东区");
        UUID area = node(tenant, east, "AREA", "片区");
        UUID team = node(tenant, area, "DEPARTMENT", "部门");
        UUID west = node(tenant, root, "REGION", "西区");
        UUID store = node(tenant, west, "STORE", "一店");
        jdbc.update(INSERT_STORE, tenant, store, "W1", "REGULAR");
        String move = "UPDATE iam_org_node SET parent_id=? WHERE id=?";
        rejects("23503", INSERT_NODE, other, east, "AREA", "跨租");
        rejects("23503", move, otherRoot, area);
        rejects("23514", move, area, area);
        rejects("23514", move, team, east);
        rejects("23514", INSERT_NODE, tenant, store, "AREA", "非法下挂");
        rejects("23514", move, store, team);
        rejects("23514", "UPDATE iam_org_node SET kind='STORE' WHERE id=?", team);
        rejects("23514", "UPDATE iam_org_node SET id=gen_random_uuid() WHERE id=?", team);
        rejects("23514", "UPDATE iam_org_node SET tenant_id=?, parent_id=? WHERE id=?", other, otherRoot, team);
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", east);
        rejects("23514", move, area, west);
        assertThat(jdbc.update(move, west, area)).isOne();
        assertThat(jdbc.queryForObject("SELECT status FROM iam_org_node WHERE id=?", String.class, team))
                .isEqualTo("ACTIVE");
    }

    @Test
    void forwardReferencesInOneStatementCannotBypassTreeChecks() {
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        rejects("23514", """
                INSERT INTO iam_org_node(tenant_id, id, parent_id, kind, name)
                VALUES (?, ?, ?, 'REGION', '甲'), (?, ?, ?, 'REGION', '乙')
                """, tenant, a, b, tenant, b, a);
        rejects("23514", """
                INSERT INTO iam_org_node(tenant_id, id, parent_id, kind, name)
                VALUES (?, ?, ?, 'AREA', '片区'), (?, ?, ?, 'STORE', '门店')
                """, tenant, a, b, tenant, b, root);
    }

    @Test
    void storeRequiresMatchingNodeAndUniqueTrimmedCodeWithinTenant() {
        UUID first = node(tenant, root, "STORE", "同名店");
        UUID next = node(tenant, root, "STORE", "同名店");
        UUID remote = node(other, otherRoot, "STORE", "同名店");
        rejects("23503", INSERT_STORE, tenant, root, "HQ", "REGULAR");
        rejects("23503", INSERT_STORE, tenant, remote, "X", "REGULAR");
        rejects("23503", INSERT_STORE, tenant, UUID.randomUUID(), "X", "REGULAR");
        rejects("23514", INSERT_STORE, tenant, first, " \t　", "REGULAR");
        jdbc.update(INSERT_STORE, tenant, first, " \tHz01　", "PREPARING");
        assertThat(jdbc.queryForObject("SELECT store_code FROM iam_store WHERE store_id=?", String.class, first))
                .isEqualTo("Hz01");
        rejects("23505", INSERT_STORE, tenant, next, "hz01", "RAMP_UP");
        rejects("23505", INSERT_STORE, tenant, next, " HZ01\n", "REGULAR");
        jdbc.update(INSERT_STORE, other, remote, "HZ01", "REGULAR");
        jdbc.update(INSERT_STORE, tenant, next, "Hz02", "REGULAR");
        rejects("23505", "UPDATE iam_store SET store_code=' hz01 ' WHERE store_id=?", next);
        rejects("23514", "UPDATE iam_store SET store_id=? WHERE store_id=?", next, first);
    }

    @Test
    void stageIsExplicitAndDatesCanBeCorrectedAndClearedIndependently() {
        UUID store = node(tenant, root, "STORE", "一店");
        rejects("23502", "INSERT INTO iam_store(tenant_id,store_id,store_code) VALUES (?,?,'A')", tenant, store);
        rejects("23502", INSERT_STORE, tenant, store, "A", null);
        rejects("23514", INSERT_STORE, tenant, store, "A", "ACTIVE");
        jdbc.update(INSERT_STORE, tenant, store, "A", "PREPARING");
        jdbc.update("""
                UPDATE iam_store SET planned_opening_date=DATE '2027-03-01', address='杭州' WHERE store_id=?
                """, store);
        jdbc.update("""
                UPDATE iam_store SET lifecycle_stage='RAMP_UP', actual_opening_date=DATE '2027-02-28'
                WHERE store_id=?
                """, store);
        var row = jdbc.queryForMap("SELECT * FROM iam_store WHERE store_id=?", store);
        assertThat(row).containsEntry("address", "杭州").containsEntry("lifecycle_stage", "RAMP_UP")
                .containsEntry("planned_opening_date", java.sql.Date.valueOf(LocalDate.of(2027, 3, 1)))
                .containsEntry("actual_opening_date", java.sql.Date.valueOf(LocalDate.of(2027, 2, 28)));
        rejects("23514", "UPDATE iam_store SET actual_opening_date=DATE '10000-01-01' WHERE store_id=?", store);
        rejects("23514", "UPDATE iam_store SET address=' ' WHERE store_id=?", store);
        jdbc.update("""
                UPDATE iam_store SET address=NULL, planned_opening_date=NULL, actual_opening_date=NULL,
                    lifecycle_stage='REGULAR' WHERE store_id=?
                """, store);
        assertThat(jdbc.queryForMap("SELECT * FROM iam_store WHERE store_id=?", store))
                .containsEntry("lifecycle_stage", "REGULAR").containsEntry("address", null)
                .containsEntry("planned_opening_date", null).containsEntry("actual_opening_date", null);
    }

    @Test
    void archiveIsTerminalForNodeAndStore() {
        UUID store = node(tenant, root, "STORE", "一店");
        jdbc.update(INSERT_STORE, tenant, store, "A", "PREPARING");
        rejects("23514", "DELETE FROM iam_store WHERE store_id=?", store);
        rejects("23514", "DELETE FROM iam_org_node WHERE id=?", store);
        jdbc.update("UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?", store);
        rejects("23514", "UPDATE iam_org_node SET status='ACTIVE' WHERE id=?", store);
        rejects("23514", "UPDATE iam_org_node SET name='改名' WHERE id=?", store);
        rejects("23514", "UPDATE iam_store SET address='杭州' WHERE store_id=?", store);
        assertThat(jdbc.queryForObject("SELECT lifecycle_stage FROM iam_store WHERE store_id=?", String.class, store))
                .isEqualTo("PREPARING");
    }

    @Test
    void membershipBindingsAreIndependentAndBothEndsAreTenantScoped() {
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account(phone, display_name, account_type)
                VALUES ('13000000000', '示例员工', 'PERSONAL') RETURNING account_id
                """, UUID.class);
        UUID member = jdbc.queryForObject("""
                INSERT INTO iam_account_tenant(account_id, tenant_id) VALUES (?, ?) RETURNING id
                """, UUID.class, account, tenant);
        UUID area = node(tenant, root, "AREA", "片区");
        for (UUID target : new UUID[]{root, area}) {
            jdbc.update(BIND, tenant, member, target, "BELONG");
            jdbc.update(BIND, tenant, member, target, "MANAGE");
        }
        rejects("23505", BIND, tenant, member, area, "MANAGE");
        rejects("23514", BIND, tenant, member, root, "USE");
        rejects("23503", BIND, other, member, otherRoot, "MANAGE");
        rejects("23503", BIND, tenant, member, otherRoot, "BELONG");
        assertThat(jdbc.update("DELETE FROM iam_member_node WHERE tenant_id=? AND membership_id=? AND relation='BELONG'",
                tenant, member)).isEqualTo(2);
        assertThat(jdbc.queryForList("""
                SELECT node_id FROM iam_member_node WHERE tenant_id=? AND membership_id=? AND relation='MANAGE'
                """, UUID.class, tenant, member)).containsExactlyInAnyOrder(root, area);
    }

    private UUID tenant(String code) {
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code, tenant_name) VALUES (?, ?) RETURNING tenant_id
                """, UUID.class, code, code);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", id);
        return id;
    }

    private UUID node(UUID owner, UUID parent, String kind, String name) {
        return jdbc.queryForObject(INSERT_NODE + " RETURNING id", UUID.class, owner, parent, kind, name);
    }

    private long[] versions(UUID owner) {
        return jdbc.queryForObject("""
                SELECT org_authz_version, org_directory_version, policy_revision FROM iam_org_state WHERE tenant_id=?
                """, (rs, i) -> new long[]{rs.getLong(1), rs.getLong(2), rs.getLong(3)}, owner);
    }

    private void assertIndex(String index, String table, String columns) {
        assertThat(jdbc.queryForObject("""
                SELECT pg_get_indexdef(indexrelid) FROM pg_index
                WHERE indexrelid=?::regclass AND indrelid=?::regclass AND indisvalid AND indisready
                """, String.class, index, table)).endsWith("USING btree (" + columns + ")");
    }

    // PostgreSQL errors abort the transaction until rollback. Isolate each negative case.
    private void rejects(String state, String sql, Object... args) {
        jdbc.execute("SAVEPOINT negative_case");
        assertThatThrownBy(() -> jdbc.update(sql, args))
                .isInstanceOf(DataIntegrityViolationException.class)
                .rootCause().isInstanceOfSatisfying(SQLException.class,
                        error -> assertThat(error.getSQLState()).isEqualTo(state));
        jdbc.execute("ROLLBACK TO SAVEPOINT negative_case");
        jdbc.execute("RELEASE SAVEPOINT negative_case");
    }
}
