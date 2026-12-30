package com.iam.org.command;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;

import static com.iam.org.command.NodeChange.invalid;

@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
public record NodeImpact(long policyRevision, long affectedMembers, long affectedStores,
                         boolean requiresRelogin, List<Sample> affectedSamples) {
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Sample(UUID membershipId, String displayName, List<UUID> roleIds) {}

    // 当前阶段以 MANAGE/BELONG 关系计算；角色授权在 M2 建表后由统一影响计算补充。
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
                ), relations AS (
                    SELECT m.id, coalesce(nullif(btrim(m.member_name), ''), a.display_name) AS label,
                           bool_or(r.relation='MANAGE' AND r.node_id = ANY(?)) AS old_scope,
                           bool_or(r.relation='MANAGE' AND (r.node_id = ANY(?) OR r.node_id=?)) AS new_scope,
                           bool_or(b.id IS NOT NULL) AS inside,
                           bool_or(b.prior <> b.proposed AND (r.relation='MANAGE' OR b.kind='STORE')) AS changed,
                           bool_or(r.node_id = ANY(?)) AS visible
                    FROM iam_member_node r JOIN iam_account_tenant m ON m.id=r.membership_id AND m.tenant_id=r.tenant_id
                    JOIN iam_account a ON a.account_id=m.account_id
                    LEFT JOIN branch b ON b.id=r.node_id
                    WHERE r.tenant_id=? AND m.status <> 'REMOVED' AND a.account_type='PERSONAL'
                    GROUP BY m.id, a.display_name
                ), affected AS (
                    SELECT * FROM relations
                    WHERE (? AND old_scope <> new_scope) OR changed OR (? AND (old_scope OR new_scope))
                ), totals AS (
                    SELECT count(*) FILTER (WHERE kind='STORE' AND (? OR prior <> proposed)) AS stores, max(depth) AS height,
                           (SELECT count(*) FROM affected) AS members FROM branch
                )
                SELECT t.*, s.id, left(s.label,100) AS label FROM totals t LEFT JOIN (
                    SELECT id, label FROM affected WHERE inside OR visible ORDER BY id LIMIT 20
                ) s ON true ORDER BY s.id
                """, rs -> {
            rs.next();
            if (moving && newIds.size() + rs.getInt("height") > 32) throw invalid();
            long members = rs.getLong("members");
            long stores = rs.getLong("stores");
            var samples = new ArrayList<Sample>();
            do {
                UUID id = rs.getObject("id", UUID.class);
                if (id != null) {
                    String name = rs.getString("label").replaceAll("[0-9]", "*");
                    samples.add(new Sample(id, name.isBlank() ? "***" : name, List.of()));
                }
            } while (rs.next());
            return new NodeImpact(policy, members, stores, members > 0, samples);
        }, before, after, tenant, node.id(), tenant, new SqlArrayValue("uuid", oldIds.toArray()),
                new SqlArrayValue("uuid", newIds.toArray()), node.id(),
                new SqlArrayValue("uuid", visible.toArray()), tenant, moving, !before.equals(after), moving);
    }
}
