package com.iam.admin.org;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.iam.admin.bff.AdminWorkspace;
import com.iam.audit.v2.CommandAudit.Actor;
import com.iam.audit.v2.CommandAudit.Request;
import com.iam.auth.WorkspaceSessions.Selection;
import com.iam.auth.WorkspaceSessions.State;
import com.iam.org.command.NodeChange;
import com.iam.org.command.NodeCommandService.Workspace;
import com.iam.token.AuthorizationChanges.Target;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

import static com.iam.org.affiliation.GrantScope.IAM;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ScopeImpactIT extends MemberFixture {
    @Test
    void movingBranchDropsItsExplicitRootAndNestedStoreUntilTheyReturn() {
        link(member, "MANAGE", east);
        UUID product = product();
        UUID unaffected = product();
        UUID management = grant(IAM, "ORG_SUBTREE", dept);
        grant(product, "ORG_SUBTREE", a);
        grant(unaffected, "ASSIGNED_STORES", a);
        assertThat(workspaceRoots(management, 1)).containsExactly(dept);

        move(dept, west, 1, new Target(member, IAM), new Target(member, product));
        assertThat(workspaceRoots(management, 2)).isEmpty();
        assertThat(version(product)).isEqualTo(2);
        assertThat(version(IAM)).isEqualTo(2);
        assertThat(version(unaffected)).isOne();

        move(dept, east, 2, new Target(member, IAM), new Target(member, product));
        assertThat(workspaceRoots(management, 3)).containsExactly(dept);
        assertThat(version(product)).isEqualTo(3);
        assertThat(version(IAM)).isEqualTo(3);
        assertThat(version(unaffected)).isOne();
    }

    @Test
    void explicitStoreKeepsOnlyOtherValidRootsAndDoesNotFollowUnmanagedMoves() {
        link(member, "MANAGE", east);
        UUID retained = node(east, "STORE");
        UUID management = grant(IAM, "ORG_SUBTREE", a, retained);
        move(a, west, 1, new Target(member, IAM));
        assertThat(workspaceRoots(management, 2)).containsExactly(retained);
        move(a, hq, 2);
        assertThat(version(IAM)).isEqualTo(2);
        assertThat(workspaceRoots(management, 2)).containsExactly(retained);
    }

    @Test
    void expandingManagementRestoresAnExplicitStoreAfterItsMove() throws Exception {
        link(member, "MANAGE", east);
        UUID management = grant(IAM, "ORG_SUBTREE", a);
        UUID roleId = jdbc.queryForObject("SELECT role_id FROM iam_member_grant WHERE id=?", UUID.class, management);
        permissions = Set.of("role.update", "member.assign");
        move(a, west, 1, new Target(member, IAM));
        String disable = "{\"status\":\"DISABLED\"}";
        assertThat(ok(preview("ROLE_STATUS", roleId, disable), 2).get("affected_stores").asInt()).isZero();
        changeLinks(List.of(), List.of(east, west), true);
        assertThat(version(IAM)).isEqualTo(3);
        assertThat(workspaceRoots(management, 3)).containsExactly(a);
        assertThat(ok(preview("ROLE_STATUS", roleId, disable), 3).get("affected_stores").asInt()).isOne();
    }

    @Test
    void affiliationsInvalidateOnlyProductsWhoseEffectiveScopeChanges() throws Exception {
        changeLinks(List.of(a), List.of(east), false);
        UUID assigned = product();
        grant(assigned, "ASSIGNED_STORES", a);
        changeLinks(List.of(b), List.of(east), false);
        UUID inherited = product();
        grant(inherited, "OWN_STORES");
        grant(IAM, "ORG_SUBTREE");

        changeLinks(List.of(b, dept), List.of(east, dept), false);
        assertThat(version(IAM)).isOne();
        assertThat(version(inherited)).isOne();
        assertAuditedProducts();
        changeLinks(List.of(a), List.of(east), true);
        assertAuditedProducts(inherited);
        assertThat(version(inherited)).isEqualTo(2);
        assertThat(version(assigned)).isOne();
        assertThat(version(IAM)).isOne();
        changeLinks(List.of(a), List.of(west), true);
        assertAuditedProducts(IAM);
        assertThat(version(IAM)).isEqualTo(2);
        assertThat(version(inherited)).isEqualTo(2);
        assertThat(version(assigned)).isOne();
    }

    private void assertAuditedProducts(UUID... expected) {
        var json = jdbc.queryForObject("""
                SELECT affected_summary->'affected_targets' FROM iam_audit_log WHERE tenant_id=? AND target=?
                    AND action='member.assign' AND after_version=? AND result='SUCCESS'
                """, String.class, tenant, member.toString(), policy());
        assertThat(json).isNotNull();
        assertThat(jdbc.queryForList("""
                SELECT (entry->>'product_id')::uuid FROM jsonb_array_elements(?::jsonb) entry
                WHERE entry->>'membership_id'=?
                """, UUID.class, json, member.toString())).containsExactlyInAnyOrder(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"OWN_STORES", "SELF"})
    void delegateCanAddDepartmentButCannotChangeInheritedStoresOutsideRoleList(String scope) throws Exception {
        link(member, "BELONG", a);
        grant(product(), scope);
        UUID otherStore = node(east, "STORE");
        asMemberDelegate();

        changeLinks(List.of(a, dept), List.of(), false);
        String transfer = body(List.of(otherStore, dept), List.of());
        error(preview("AFFILIATIONS", member, transfer), 403, "ACCESS_DENIED");
        error(replace(member, transfer), 403, "ACCESS_DENIED");
        assertThat(links(member)).containsExactlyInAnyOrder("BELONG:" + a, "BELONG:" + dept);
        assertThat(policy()).isEqualTo(2);
    }

    @Test
    void delegateCanEditRedundantRootsButCannotChangeInheritedSubtreeOutsideRoleList() throws Exception {
        link(member, "MANAGE", east);
        grant(product(), "ORG_SUBTREE");
        asMemberDelegate();

        changeLinks(List.of(), List.of(east, dept), false);
        changeLinks(List.of(), List.of(east), false);
        String narrower = body(List.of(), List.of(dept));
        error(preview("AFFILIATIONS", member, narrower), 403, "ACCESS_DENIED");
        error(replace(member, narrower), 403, "ACCESS_DENIED");
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isEqualTo(3);
    }

    private void asMemberDelegate() {
        UUID delegate = personal("Delegate");
        link(delegate, "MANAGE", east);
        UUID source = grantTo(delegate, IAM, "ORG_SUBTREE");
        role = jdbc.queryForObject("SELECT role_id FROM iam_member_grant WHERE id=?", UUID.class, source);
        jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,'member.assign')", tenant, role, IAM);
        actor = new Actor(jdbc.queryForObject("SELECT account_id FROM iam_account_tenant WHERE id=?",
                UUID.class, delegate), delegate, tenant);
        permissions = Set.of("member.assign");
        roots = Set.of(east);
    }

    private void changeLinks(List<UUID> belong, List<UUID> manage, boolean relogin) throws Exception {
        long revision = policy();
        String json = body(belong, manage);
        var impact = ok(preview("AFFILIATIONS", member, json), revision);
        assertThat(impact.get("affected_members").asInt()).isOne();
        assertThat(impact.get("requires_relogin").asBoolean()).isEqualTo(relogin);
        assertThat(impact.at("/affected_samples/0/role_ids").size()).isEqualTo(relogin ? 1 : 0);
        ok(replace(member, json).header(POLICY, revision), revision + 1);
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary->>'requires_relogin' FROM iam_audit_log
                WHERE tenant_id=? AND target=? AND action='member.assign' AND after_version=? AND result='SUCCESS'
                """, String.class, tenant, member.toString(), revision + 1)).isEqualTo(Boolean.toString(relogin));
        if (!relogin) assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_authz_state WHERE tenant_id=? AND membership_id=?
                """, Integer.class, tenant, member)).isZero();
    }

    private void move(UUID id, UUID parent, long revision, Target... targets) {
        var workspace = new Workspace(actor, "1", action -> roots);
        var change = NodeChange.edit(JSON.createObjectNode().put("parent_id", parent.toString()));
        var impact = commands.preview(workspace, id, change);
        assertThat(impact.targets()).containsExactlyInAnyOrder(targets);
        assertThat(impact.requiresRelogin()).isEqualTo(targets.length > 0);
        var request = new Request(UUID.randomUUID(), actor, "org.move", id, null);
        commands.write(workspace, request, change, revision, impact.policyRevision());
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary->>'requires_relogin' FROM iam_audit_log
                WHERE request_id=? AND result='SUCCESS'
                """, String.class, request.requestId().toString())).isEqualTo(Boolean.toString(targets.length > 0));
    }

    private Set<UUID> workspaceRoots(UUID grant, long version) {
        UUID account = jdbc.queryForObject("SELECT account_id FROM iam_account_tenant WHERE id=?", UUID.class, member);
        UUID roleId = jdbc.queryForObject("SELECT role_id FROM iam_member_grant WHERE id=?", UUID.class, grant);
        var http = new MockHttpServletRequest();
        var sessions = mock(AdminWorkspace.class);
        when(sessions.read(http)).thenReturn(new State(sid, account, "test", 1, 1,
                new Selection(tenant, member, roleId, grant, version)));
        return new WorkspaceAccess(sessions, jdbc).requireRead(http, tenant, "1", (String) null).roots();
    }

    private long version(UUID product) {
        return jdbc.queryForObject("""
                SELECT coalesce(max(authz_version),1) FROM iam_authz_state
                WHERE tenant_id=? AND membership_id=? AND product_id=?
                """, Long.class, tenant, member, product);
    }

    private UUID product() {
        UUID id = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES (?,?) RETURNING id",
                UUID.class, code().toUpperCase(), code());
        jdbc.update("INSERT INTO iam_permission_domain VALUES (?,?,1)", id, id);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,now())", tenant, id);
        return id;
    }

    private UUID grant(UUID product, String scope, UUID... use) {
        return grantTo(member, product, scope, use);
    }

    private UUID grantTo(UUID holder, UUID product, String scope, UUID... use) {
        UUID roleId = jdbc.queryForObject("""
                INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,?,'CUSTOM') RETURNING id
                """, UUID.class, tenant, code());
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,?::iam_range_kind)",
                tenant, roleId, product, scope);
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?) RETURNING id
                """, UUID.class, tenant, holder, roleId, product);
        if (product.equals(IAM)) {
            jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,'org.read')", tenant, roleId, product);
            jdbc.update("INSERT INTO iam_grant_node VALUES (?,?,?,?,'ASSIGN')", tenant, id, product, hq);
        }
        for (UUID root : use) jdbc.update("INSERT INTO iam_grant_node VALUES (?,?,?,?,'USE')", tenant, id, product, root);
        return id;
    }
}
