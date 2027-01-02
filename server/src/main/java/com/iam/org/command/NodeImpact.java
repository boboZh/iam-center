package com.iam.org.command;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.org.affiliation.MemberDisplayName;
import com.iam.token.AuthorizationChanges.Target;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;

import static com.iam.org.command.NodeChange.invalid;

@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public record NodeImpact(long policyRevision, long affectedMembers, long affectedStores,
                         boolean requiresRelogin, List<Sample> affectedSamples,
                         @com.fasterxml.jackson.annotation.JsonIgnore List<Target> targets) {
    public NodeImpact(long policyRevision, long affectedMembers, long affectedStores, boolean requiresRelogin,
                      List<Sample> affectedSamples) {
        this(policyRevision, affectedMembers, affectedStores, requiresRelogin, affectedSamples, List.of());
    }
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Sample(UUID membershipId, String displayName, List<UUID> roleIds) {}

    static NodeImpact calculate(JdbcTemplate jdbc, UUID tenant, long policy, NodeTree.Path source,
                                NodeTree.Path destination, NodeChange change, Set<UUID> roots) {
        var node = source.node();
        if (change.sameStructure(node)) return new NodeImpact(policy, 0, 0, false, List.of());
        if ("org.update".equals(change.action())) {
            return new NodeImpact(policy, 0, node.store() ? 1 : 0, false, List.of());
        }
        boolean moving = destination != null;
        // 调入路径已校验为全链 ACTIVE。自身和后代保留原状态，按归档优先于停用逐层合成。
        String before = source.effective(node.status());
        String after = moving ? node.status() : source.effective(change.value("status"));
        var oldIds = source.ids();
        var newIds = moving ? destination.ids() : List.<UUID>of();
        var visible = new ArrayList<UUID>();
        for (List<UUID> path : List.of(oldIds, newIds)) {
            for (int i = path.size() - 1; i >= 0; i--) {
                if (roots.contains(path.get(i))) {
                    visible.addAll(path.subList(0, i + 1));
                    break;
                }
            }
        }
        // 同时管辖迁出和迁入分支的任职不因这次调区改变范围。自身管辖随节点移动。
        return jdbc.query("""
                WITH RECURSIVE branch AS (
                    SELECT id, kind, 0 AS depth, ?::text AS prior, ?::text AS proposed
                    FROM iam_org_node WHERE tenant_id=? AND id=?
                    UNION ALL
                    SELECT n.id, n.kind, b.depth+1,
                           CASE WHEN n.status='ARCHIVED' OR b.prior='ACTIVE' THEN n.status ELSE b.prior END,
                           CASE WHEN n.status='ARCHIVED' OR b.proposed='ACTIVE' THEN n.status ELSE b.proposed END
                    FROM branch b JOIN iam_org_node n ON n.parent_id=b.id
                    WHERE n.tenant_id=?
                ), grants AS (
                    SELECT g.*,d.scope_type FROM iam_member_grant g JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                    JOIN iam_access_role role ON role.tenant_id=g.tenant_id AND role.id=g.role_id
                    WHERE g.tenant_id=? AND g.revoked_at IS NULL AND role.status='ACTIVE'
                ), narrowed AS (
                    SELECT g.id AS grant_id,g.membership_id,n.node_id,g.tenant_id
                    FROM grants g JOIN iam_grant_node n ON n.tenant_id=g.tenant_id AND n.grant_id=g.id
                    WHERE g.scope_type='ORG_SUBTREE' AND n.purpose='USE'
                ), paths AS (
                    SELECT id AS leaf,id,parent_id,tenant_id FROM iam_org_node
                    WHERE tenant_id=? AND id IN (SELECT node_id FROM narrowed)
                    UNION ALL
                    SELECT p.leaf,n.id,n.parent_id,n.tenant_id FROM paths p
                    JOIN iam_org_node n ON n.tenant_id=p.tenant_id AND n.id=p.parent_id
                ), coverage AS (
                    -- 分支内部祖先随迁，分支外祖先仅在迁入后替换为新父路径。
                    SELECT u.grant_id,u.node_id,
                           bool_or(p.id IS NOT NULL) AS prior,
                           bool_or(CASE WHEN ? AND b.id IS NOT NULL THEN
                               (p.id IN (SELECT id FROM branch) OR m.node_id=ANY(?))
                               ELSE p.id IS NOT NULL END) AS proposed
                    FROM narrowed u LEFT JOIN branch b ON b.id=u.node_id
                    JOIN iam_member_node m ON m.tenant_id=u.tenant_id AND m.membership_id=u.membership_id
                        AND m.relation='MANAGE'
                    LEFT JOIN paths p ON p.leaf=u.node_id AND p.id=m.node_id
                    GROUP BY u.grant_id,u.node_id
                ), anchors AS (
                    SELECT tenant_id,membership_id,node_id,relation::text,NULL::uuid AS grant_id,
                           NULL::uuid AS role_id,'LINK' AS purpose,true AS prior,true AS proposed FROM iam_member_node WHERE tenant_id=?
                    UNION ALL
                    SELECT g.tenant_id,g.membership_id,n.node_id,'MANAGE',g.id,g.role_id,n.purpose::text,
                           CASE WHEN n.purpose='USE' AND g.scope_type='ORG_SUBTREE' THEN coalesce(c.prior,false) ELSE true END,
                           CASE WHEN n.purpose='USE' AND g.scope_type='ORG_SUBTREE' THEN coalesce(c.proposed,false) ELSE true END
                    FROM grants g JOIN iam_grant_node n ON n.tenant_id=g.tenant_id AND n.grant_id=g.id
                    LEFT JOIN coverage c ON c.grant_id=g.id AND c.node_id=n.node_id
                    UNION ALL
                    SELECT g.tenant_id,g.membership_id,r.node_id,r.relation::text,g.id,g.role_id,'USE',true,true
                    FROM grants g JOIN iam_member_node r USING(tenant_id,membership_id)
                    WHERE ((r.relation='MANAGE' AND g.scope_type='ORG_SUBTREE')
                           OR (r.relation='BELONG' AND g.scope_type IN ('OWN_STORES','SELF')))
                      AND NOT EXISTS (SELECT FROM iam_grant_node n WHERE n.tenant_id=g.tenant_id
                        AND n.grant_id=g.id AND n.purpose='USE')
                    UNION ALL
                    SELECT g.tenant_id,g.membership_id,n.id,'MANAGE',g.id,g.role_id,'USE',true,true
                    FROM grants g JOIN iam_org_node n USING(tenant_id) WHERE g.scope_type='TENANT' AND n.kind='HQ'
                ), relations AS (
                    SELECT m.id, %s AS label,r.role_id,r.grant_id,
                           bool_or(r.prior AND r.relation='MANAGE' AND r.node_id = ANY(?)) AS old_scope,
                           bool_or(r.proposed AND r.relation='MANAGE' AND (r.node_id = ANY(?) OR r.node_id=?)) AS new_scope,
                           bool_or(b.id IS NOT NULL) AS inside,
                           bool_or(r.prior <> r.proposed OR (r.prior AND b.prior <> b.proposed
                               AND (r.relation='MANAGE' OR b.kind='STORE'))) AS changed,
                           bool_or(r.node_id = ANY(?)) AS visible
                    FROM anchors r JOIN iam_account_tenant m ON m.id=r.membership_id AND m.tenant_id=r.tenant_id
                    JOIN iam_account a ON a.account_id=m.account_id
                    LEFT JOIN branch b ON b.id=r.node_id
                    WHERE r.tenant_id=? AND m.status <> 'REMOVED' AND a.account_type='PERSONAL'
                    GROUP BY m.id, a.display_name,r.grant_id,r.role_id,r.purpose
                ), differences AS (
                    SELECT * FROM relations WHERE (? AND old_scope <> new_scope) OR changed OR (? AND (old_scope OR new_scope))
                ), affected AS (
                    SELECT id,label,bool_or(inside OR visible) AS can_sample,
                           array_remove(array_agg(DISTINCT role_id ORDER BY role_id),NULL) AS roles FROM differences
                GROUP BY id,label
                ), totals AS (
                    SELECT count(*) FILTER (WHERE kind='STORE' AND (? OR prior <> proposed)) AS stores, max(depth) AS height,
                           (SELECT count(*) FROM affected) AS members,
                           ARRAY(SELECT DISTINCT g.membership_id::text||':'||g.product_id::text
                                 FROM differences d JOIN grants g ON g.id=d.grant_id) AS targets FROM branch
                )
                SELECT t.*, s.id, s.label, s.roles FROM totals t LEFT JOIN (
                    SELECT id, label,roles[1:50] AS roles FROM affected WHERE can_sample ORDER BY id LIMIT 20
                ) s ON true ORDER BY s.id
                """.formatted(MemberDisplayName.SQL), rs -> {
            rs.next();
            if (moving && newIds.size() + rs.getInt("height") > 32) throw invalid();
            long members = rs.getLong("members");
            long stores = rs.getLong("stores");
            var targets = new ArrayList<Target>();
            for (String pair : (String[]) rs.getArray("targets").getArray()) {
                targets.add(new Target(UUID.fromString(pair.substring(0,36)), UUID.fromString(pair.substring(37))));
            }
            var samples = new ArrayList<Sample>();
            do {
                UUID id = rs.getObject("id", UUID.class);
                if (id != null) {
                    String name = MemberDisplayName.fromLabel(rs.getString("label"));
                    samples.add(new Sample(id, name, List.of((UUID[]) rs.getArray("roles").getArray())));
                }
            } while (rs.next());
            return new NodeImpact(policy, members, stores, !targets.isEmpty(), samples, targets);
        }, before, after, tenant, node.id(), tenant, tenant, tenant, moving, new SqlArrayValue("uuid", newIds.toArray()),
                tenant, new SqlArrayValue("uuid", oldIds.toArray()),
                new SqlArrayValue("uuid", newIds.toArray()), node.id(),
                new SqlArrayValue("uuid", visible.toArray()), tenant, moving, !before.equals(after), moving);
    }
}
