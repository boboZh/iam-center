package com.iam.rbac.management;

import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.org.affiliation.GrantScope;
import com.iam.org.affiliation.GrantScope.Entry;
import com.iam.org.affiliation.GrantScope.Grant;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.affiliation.MemberDirectory.View;
import com.iam.rbac.catalog.CatalogAccess;
import com.iam.rbac.management.Changes.Change;
import com.iam.rbac.management.Changes.GrantCreate;
import com.iam.rbac.management.Changes.Key;
import com.iam.rbac.management.Changes.Nodes;
import com.iam.rbac.management.Changes.Revoke;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

import static com.iam.common.v2.CommandConflict.Code.REQUEST_CONFLICT;
import static com.iam.common.v2.CommandConflict.Code.VERSION_CONFLICT;
import static com.iam.org.affiliation.GrantScope.IAM;
import static com.iam.rbac.management.RoleDirectory.denied;

@Component
class GrantChanges {
    record Plan(UUID tenant, UUID member, String name, Entry before, Entry after) {
        boolean changed() { return !Objects.equals(before, after); }
        UUID product() { return (before == null ? after : before).grant().productId(); }
    }
    private final MemberDirectory members;
    private final GrantScope scopes;
    private final CatalogAccess catalog;
    private final RoleChanges roles;
    private final JdbcTemplate jdbc;

    GrantChanges(MemberDirectory members, GrantScope scopes, CatalogAccess catalog, RoleChanges roles, JdbcTemplate jdbc) {
        this.members = members;
        this.scopes = scopes;
        this.catalog = catalog;
        this.roles = roles;
        this.jdbc = jdbc;
    }

    UUID holder(UUID tenant, UUID grant) {
        return jdbc.queryForList("""
                SELECT membership_id FROM iam_member_grant WHERE tenant_id=? AND id=? AND revoked_at IS NULL
                """, UUID.class, tenant, grant).stream().findFirst().orElseThrow(RoleDirectory::missing);
    }

    Plan plan(View view, UUID member, UUID target, Change change, Long expected) {
        UUID tenant = view.scope().tenantId();
        if (member.equals(view.scope().membershipId())) throw denied();
        boolean revoke = change instanceof Revoke;
        var person = members.target(view, member, !revoke);
        // 写事务已按任职加锁，随后用独立语句读取全部未撤销授权。停订、停用和不可见域都占用名额。
        var current = scopes.current(tenant, member);
        Entry before = null;
        Entry after = null;
        if (change instanceof GrantCreate create) {
            Key key = create.key();
            String scope = roles.assignable(tenant, key);
            after = entry(UUID.randomUUID(), 1, key, create.nodes(), scope);
            scopes.validate(view, member, null, after);
            if (current.size() >= 200 || current.stream().anyMatch(e -> e.grant().productId().equals(key.productId())
                    && e.grant().roleId().equals(key.roleId()))) throw new CommandConflict(REQUEST_CONFLICT);
        } else {
            before = current.stream().filter(e -> e.grant().id().equals(target)).findFirst().orElseThrow(RoleDirectory::missing);
            Grant grant = before.grant();
            if (revoke) {
                catalog.require(tenant, grant.productId(), CatalogAccess.Use.REVOKE);
            } else {
                var key = new Key(grant.roleId(), grant.productId());
                after = entry(target, grant.revision(), key, (Nodes) change, roles.assignable(tenant, key));
            }
            scopes.validate(view, member, before, after);
            if (expected != null && expected != grant.revision()) throw new CommandConflict(VERSION_CONFLICT);
        }
        return new Plan(tenant, member, person.name(), before, after);
    }

    private static Entry entry(UUID id, long revision, Key key, Nodes input, String scope) {
        Set<UUID> assign = input.assign();
        if (IAM.equals(key.productId()) && assign == null) assign = Set.of();
        return new Entry(new Grant(id, revision, key.roleId(), key.productId(), input.use(), assign), scope);
    }

    Receipt apply(Plan plan) {
        UUID tenant = plan.tenant();
        Grant grant = (plan.after() == null ? plan.before() : plan.after()).grant();
        if (!plan.changed()) return new Receipt(grant.id(), grant.revision());
        boolean create = plan.before() == null;
        if (create) {
            jdbc.update("""
                    INSERT INTO iam_member_grant(tenant_id,id,membership_id,role_id,product_id) VALUES (?,?,?,?,?)
                    """, tenant, grant.id(), plan.member(), grant.roleId(), grant.productId());
        } else {
            int updated = jdbc.update("""
                    UPDATE iam_member_grant SET revision=revision+1,
                        revoked_at=CASE WHEN ? THEN clock_timestamp() ELSE NULL END
                    WHERE tenant_id=? AND id=? AND revision=? AND revoked_at IS NULL
                    """, plan.after() == null, tenant, grant.id(), grant.revision());
            if (updated != 1) throw new CommandConflict(VERSION_CONFLICT);
            if (plan.after() == null) return new Receipt(grant.id(), grant.revision() + 1);
            jdbc.update("DELETE FROM iam_grant_node WHERE tenant_id=? AND grant_id=?", tenant, grant.id());
        }
        writeNodes(tenant, grant, "USE", grant.useNodeIds());
        writeNodes(tenant, grant, "ASSIGN", grant.assignNodeIds());
        return new Receipt(grant.id(), create ? 1 : grant.revision() + 1);
    }

    private void writeNodes(UUID tenant, Grant grant, String purpose, Set<UUID> ids) {
        if (ids == null || ids.isEmpty()) return;
        jdbc.update("""
                INSERT INTO iam_grant_node(tenant_id,grant_id,product_id,purpose,node_id)
                SELECT ?,?,?,?,unnest(?)
                """, tenant, grant.id(), grant.productId(), purpose, new SqlArrayValue("uuid", ids.toArray()));
    }
}
