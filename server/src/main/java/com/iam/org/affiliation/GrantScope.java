package com.iam.org.affiliation;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.org.affiliation.MemberDirectory.View;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

import static com.iam.org.command.NodeChange.invalid;

/** 任职、管理授权与业务授权的范围校验。只读显式节点及其祖先，不将继承范围展开写入。 */
@Component
public class GrantScope {
    public static final UUID IAM = UUID.fromString("00000000-0000-0000-0000-000000000001");
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Grant(UUID id, long revision, UUID roleId, UUID productId, Set<UUID> useNodeIds,
                        Set<UUID> assignNodeIds) {}
    public record Entry(Grant grant, String scope) {}
    private record Node(boolean store, boolean active, Set<UUID> ancestors) {}
    private record Pair(UUID role, UUID product) {}
    private record Limits(boolean tenant, Set<UUID> assign, Set<Pair> allowed) {}
    private final JdbcTemplate jdbc;

    public GrantScope(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public List<Entry> current(UUID tenant, UUID member) {
        return jdbc.query("""
                SELECT g.id,g.revision,g.role_id,g.product_id,d.scope_type,
                    ARRAY(SELECT node_id FROM iam_grant_node n WHERE n.tenant_id=g.tenant_id
                          AND n.grant_id=g.id AND n.purpose='USE' ORDER BY node_id),
                    ARRAY(SELECT node_id FROM iam_grant_node n WHERE n.tenant_id=g.tenant_id
                          AND n.grant_id=g.id AND n.purpose='ASSIGN' ORDER BY node_id)
                FROM iam_member_grant g JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                WHERE g.tenant_id=? AND g.membership_id=? AND g.revoked_at IS NULL ORDER BY g.product_id,g.role_id
                """, (rs, i) -> {
            UUID product = rs.getObject(4, UUID.class);
            return new Entry(new Grant(rs.getObject(1, UUID.class), rs.getLong(2), rs.getObject(3, UUID.class),
                    product, Set.of((UUID[]) rs.getArray(6).getArray()),
                    product.equals(IAM) ? Set.of((UUID[]) rs.getArray(7).getArray()) : null), rs.getString(5));
        }, tenant, member);
    }

    private Limits limits(View view) {
        var s = view.scope();
        var source = jdbc.query("""
                SELECT d.scope_type,ARRAY(SELECT node_id FROM iam_grant_node n WHERE n.tenant_id=g.tenant_id
                    AND n.grant_id=g.id AND n.purpose='ASSIGN'),
                    (SELECT id FROM iam_org_node WHERE tenant_id=g.tenant_id AND kind='HQ')
                FROM iam_member_grant g JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                JOIN iam_access_role r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                WHERE g.tenant_id=? AND g.membership_id=? AND g.role_id=? AND g.product_id=?
                AND g.revoked_at IS NULL AND r.status='ACTIVE'
                """, rs -> {
            if (!rs.next()) return null;
            var assigned = Set.of((UUID[]) rs.getArray(2).getArray());
            boolean tenant = "TENANT".equals(rs.getString(1));
            if (tenant && assigned.contains(rs.getObject(3, UUID.class))) assigned = Set.of();
            return new Limits(tenant, assigned, new HashSet<>());
        }, s.tenantId(), s.membershipId(), s.roleId(), IAM);
        if (source == null || !source.tenant() && source.assign().isEmpty()) return null;
        jdbc.query("""
                SELECT target_role_id,product_id FROM iam_delegated_role WHERE tenant_id=? AND source_role_id=?
                """, rs -> { source.allowed().add(new Pair(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class))); },
                s.tenantId(), s.roleId());
        return source;
    }

    public List<Grant> visible(View view, UUID member) {
        var entries = current(view.scope().tenantId(), member);
        if (view.admin()) return entries.stream().map(Entry::grant).toList();
        if (entries.isEmpty()) return List.of();
        var limits = limits(view);
        if (limits == null) return List.of();
        var affiliations = affiliations(view.scope().tenantId(), member);
        var nodes = nodes(view.scope().tenantId(), entries, affiliations);
        return entries.stream().filter(e -> permitted(view, limits, e, affiliations, nodes)).map(Entry::grant).toList();
    }

    public void validate(View view, UUID member, Entry before, Entry after) {
        UUID tenant = view.scope().tenantId();
        var affiliations = affiliations(tenant, member);
        var entries = new ArrayList<Entry>();
        if (before != null) entries.add(before);
        if (after != null) entries.add(after);
        var nodes = nodes(tenant, entries, affiliations);
        if (!view.admin()) {
            var limits = limits(view);
            if (limits == null || entries.stream().anyMatch(e -> !permitted(view, limits, e, affiliations, nodes))) throw denied();
        }
        if (after == null) return;
        var grant = after.grant();
        if (IAM.equals(grant.productId())) {
            if (!view.admin()) throw denied();
            if ("SELF".equals(after.scope())) throw invalid();
            if (!"TENANT".equals(after.scope()) && grant.assignNodeIds().isEmpty()) throw invalid();
            for (UUID id : grant.assignNodeIds()) requireActive(nodes, id);
        } else if (grant.assignNodeIds() != null) throw invalid();
        if ("TENANT".equals(after.scope()) && !grant.useNodeIds().isEmpty()
                || "ASSIGNED_STORES".equals(after.scope()) && grant.useNodeIds().isEmpty()) throw invalid();
        for (UUID id : grant.useNodeIds()) {
            Node node = requireActive(nodes, id);
            if (!"ORG_SUBTREE".equals(after.scope()) && !node.store()) throw invalid();
        }
        validateNarrowing(after, affiliations, nodes);
    }

    public void checkAffiliations(View view, UUID member, Affiliations before, Affiliations after) {
        UUID tenant = view.scope().tenantId();
        List<Entry> entries = current(tenant, member);
        if (entries.isEmpty() || before.equals(after)) return;
        var nodes = nodes(tenant, entries, after);
        Limits limits = view.admin() ? null : limits(view);
        var prior = view.admin() ? Map.<UUID, Node>of() : nodes(tenant, entries, before);
        boolean storesChanged = !view.admin() && !directStores(before, prior).equals(directStores(after, nodes));
        // 管辖根可以重叠。前后各根都被另一侧覆盖时，实际管辖的子树并未改变。
        boolean managementChanged = !view.admin()
                && (before.manage().stream().anyMatch(id -> !under(prior.get(id), after.manage()))
                || after.manage().stream().anyMatch(id -> !under(nodes.get(id), before.manage())));
        for (Entry e : entries) {
            validateNarrowing(e, after, nodes);
            if (view.admin()) continue;
            // 调区后失效的显式根可能随新增管辖恢复，仍需复核受托人的分配权限。
            if (!e.grant().useNodeIds().isEmpty() && (!"ORG_SUBTREE".equals(e.scope())
                    || e.grant().useNodeIds().stream().allMatch(id -> under(prior.get(id), before.manage())))) continue;
            boolean changesScope = switch (e.scope()) {
                case "ORG_SUBTREE" -> managementChanged;
                case "OWN_STORES", "SELF" -> storesChanged;
                default -> false;
            };
            if (!changesScope) continue;
            // 受托人不能借改归属扩张管理域或白名单外的业务授权。
            if (limits == null || !permitted(view, limits, e, after, nodes)
                    || !permitted(view, limits, e, before, prior)) throw denied();
        }
    }

    private static Set<UUID> directStores(Affiliations links, Map<UUID, Node> nodes) {
        return links.belong().stream().filter(id -> nodes.get(id).store())
                .collect(java.util.stream.Collectors.toSet());
    }

    private static void validateNarrowing(Entry entry, Affiliations affiliations, Map<UUID, Node> nodes) {
        for (UUID id : entry.grant().useNodeIds()) {
            if ("ORG_SUBTREE".equals(entry.scope()) && !under(nodes.get(id), affiliations.manage())) throw invalid();
            if (("OWN_STORES".equals(entry.scope()) || "SELF".equals(entry.scope()))
                    && !affiliations.belong().contains(id)) throw invalid();
        }
    }

    private static boolean permitted(View view, Limits limits, Entry entry, Affiliations links, Map<UUID, Node> nodes) {
        Grant grant = entry.grant();
        if (grant.productId().equals(IAM) || !limits.allowed().contains(new Pair(grant.roleId(), grant.productId()))) return false;
        if ("TENANT".equals(entry.scope())) {
            return limits.tenant() && limits.assign().isEmpty();
        }
        Set<UUID> roots = grant.useNodeIds();
        if (roots.isEmpty()) {
            roots = switch (entry.scope()) {
                case "ORG_SUBTREE" -> links.manage();
                case "OWN_STORES", "SELF" -> directStores(links, nodes);
                default -> Set.of();
            };
        }
        if (roots.isEmpty() && !limits.assign().isEmpty()) return false;
        for (UUID root : roots) {
            Node node = nodes.get(root);
            if (!under(node, view.scope().roots()) || !limits.assign().isEmpty() && !under(node, limits.assign())) return false;
        }
        return true;
    }

    private Affiliations affiliations(UUID tenant, UUID member) {
        var belong = new HashSet<UUID>();
        var manage = new HashSet<UUID>();
        jdbc.query("SELECT node_id,relation FROM iam_member_node WHERE tenant_id=? AND membership_id=?", rs -> {
            ("MANAGE".equals(rs.getString(2)) ? manage : belong).add(rs.getObject(1, UUID.class));
        }, tenant, member);
        return new Affiliations(belong, manage);
    }

    private Map<UUID, Node> nodes(UUID tenant, List<Entry> entries, Affiliations links) {
        var ids = new HashSet<>(links.belong());
        ids.addAll(links.manage());
        for (Entry entry : entries) {
            ids.addAll(entry.grant().useNodeIds());
            if (entry.grant().assignNodeIds() != null) ids.addAll(entry.grant().assignNodeIds());
        }
        Map<UUID, Node> result = new HashMap<>();
        jdbc.query("""
                WITH RECURSIVE paths AS (
                    SELECT id AS leaf,id,parent_id,kind='STORE' AS store,status='ACTIVE' AS active
                    FROM iam_org_node WHERE tenant_id=? AND id=ANY(?)
                    UNION ALL
                    SELECT p.leaf,n.id,n.parent_id,p.store,n.status='ACTIVE'
                    FROM paths p JOIN iam_org_node n ON n.id=p.parent_id AND n.tenant_id=?
                )
                SELECT leaf,store,bool_and(active),array_agg(id) FROM paths GROUP BY leaf,store
                """, rs -> {
            result.put(rs.getObject(1, UUID.class), new Node(rs.getBoolean(2), rs.getBoolean(3),
                    Set.of((UUID[]) rs.getArray(4).getArray())));
        }, tenant, new SqlArrayValue("uuid", ids.toArray()), tenant);
        return result;
    }

    private static boolean under(Node node, Set<UUID> roots) {
        return node != null && !java.util.Collections.disjoint(node.ancestors(), roots);
    }

    private static Node requireActive(Map<UUID, Node> nodes, UUID id) {
        Node node = nodes.get(id);
        if (node == null || !node.active()) throw invalid();
        return node;
    }

    private static BusinessException denied() { return new BusinessException(ErrorCode.ACCESS_DENIED); }
}
