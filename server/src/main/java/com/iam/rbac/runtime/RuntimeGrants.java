package com.iam.rbac.runtime;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.org.affiliation.MemberDisplayName;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

/** 只解析单条有效授权的根和本次所需权限，不展开全租户门店。 */
@Component
class RuntimeGrants {
    record Domain(UUID tenant, UUID product, UUID hq, long structure, long directory, long policy,
                  long catalog, long entitlement) {}
    record Grant(UUID role, String name, UUID id, String type, Set<UUID> roots,
                 Set<String> permissions, long version) {
        boolean tenant() { return "TENANT".equals(type); }
        boolean self() { return "SELF".equals(type); }
        boolean subtree() { return tenant() || "ORG_SUBTREE".equals(type); }
        boolean tenantView() { return tenant() || self() || roots.size()>1; }
        String restriction() { return self() ? "SELF" : "NONE"; }

        boolean permits(String code, String kind, String view, boolean empty) {
            return kind!=null && permissions.contains(code) && supports(type,kind,view,empty);
        }

        static boolean supports(String type, String kind, String view, boolean empty) {
            return switch (kind) {
                case "TENANT" -> type.equals("TENANT") && view.equals("TENANT");
                case "REGION" -> (type.equals("TENANT") || type.equals("ORG_SUBTREE")) && !view.equals("STORE") && !empty;
                case "STORE" -> !empty;
                case "RESOURCE" -> true;
                default -> false;
            };
        }
    }

    private final JdbcTemplate jdbc;

    RuntimeGrants(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    Domain domain(UUID tenant, String product) {
        return jdbc.query("""
                SELECT p.id,h.id,o.org_authz_version,o.org_directory_version,o.policy_revision,
                    coalesce(d.catalog_version,0),s.entitlement_version,
                    EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key='iam:org:authz:'||o.tenant_id)
                FROM iam_org_state o JOIN iam_org_node h ON h.tenant_id=o.tenant_id AND h.kind='HQ'
                JOIN iam_tenant_subscription s ON s.tenant_id=o.tenant_id
                JOIN iam_product p ON p.id=s.product_id LEFT JOIN iam_permission_domain d ON d.product_id=p.id
                WHERE o.tenant_id=? AND p.product_code=?
                """, rs -> {
            if (!rs.next() || rs.getBoolean(8)) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            return new Domain(tenant,rs.getObject(1,UUID.class),rs.getObject(2,UUID.class),rs.getLong(3),
                    rs.getLong(4),rs.getLong(5),rs.getLong(6),rs.getLong(7));
        },tenant,product);
    }

    private static final String GUARDED = """
            EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key IN (
                'iam:account:ver:'||m.account_id,
                'iam:membership:'||m.account_id||':'||m.tenant_id||':'||m.id,
                'iam:authz:'||m.tenant_id||':'||m.id||':'||g.product_id))
            """;

    // g 为当前授权、d 为角色域。只有原始 USE 为空才继承。收窄根迁出管辖后即使仍有其他管辖也不回退。
    private static final String ROOTS = """
            WITH RECURSIVE narrowed AS (
                SELECT node_id FROM iam_grant_node
                WHERE tenant_id=g.tenant_id AND grant_id=g.id AND purpose='USE'
            ), inherited AS (
                SELECT l.node_id FROM iam_member_node l JOIN iam_org_node n
                  ON n.tenant_id=l.tenant_id AND n.id=l.node_id
                WHERE l.tenant_id=g.tenant_id AND l.membership_id=g.membership_id
                  AND ((d.scope_type='ORG_SUBTREE' AND l.relation='MANAGE')
                    OR (d.scope_type IN ('OWN_STORES','SELF') AND l.relation='BELONG' AND n.kind='STORE'))
            ), lineage(root,node_id) AS (
                SELECT node_id,node_id FROM narrowed WHERE d.scope_type='ORG_SUBTREE'
                UNION ALL
                SELECT l.root,n.parent_id FROM lineage l JOIN iam_org_node n
                  ON n.tenant_id=g.tenant_id AND n.id=l.node_id WHERE n.parent_id IS NOT NULL
            )
            SELECT node_id FROM inherited WHERE NOT EXISTS (SELECT FROM narrowed)
            UNION ALL
            SELECT node_id FROM narrowed WHERE d.scope_type='ASSIGNED_STORES'
              OR (d.scope_type IN ('SELF','OWN_STORES') AND node_id IN (SELECT node_id FROM inherited))
              OR node_id IN (SELECT root FROM lineage JOIN inherited USING(node_id))
            """;

    List<Grant> read(Domain d, UUID member, List<String> codes) {
        return jdbc.query("""
                SELECT r.id,r.name,g.id,d.scope_type,ARRAY(%s),
                    ARRAY(SELECT p.permission_code FROM iam_role_permission p
                          WHERE p.tenant_id=g.tenant_id AND p.role_id=g.role_id AND p.product_id=g.product_id
                            AND p.permission_code=ANY(?)),coalesce(z.authz_version,1),%s
                FROM iam_member_grant g JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                JOIN iam_access_role r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                JOIN iam_account_tenant m ON m.tenant_id=g.tenant_id AND m.id=g.membership_id
                JOIN iam_account a ON a.account_id=m.account_id
                LEFT JOIN iam_authz_state z ON z.tenant_id=m.tenant_id AND z.membership_id=m.id AND z.product_id=g.product_id
                WHERE g.tenant_id=? AND g.product_id=? AND g.membership_id=? AND g.revoked_at IS NULL
                  AND r.status='ACTIVE' AND m.status='ACTIVE' AND a.status='ACTIVE' AND a.account_type='PERSONAL'
                ORDER BY r.name,r.id
                """.formatted(ROOTS,GUARDED), (rs,i) -> {
            if (rs.getBoolean(8)) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            String type = rs.getString(4);
            Set<UUID> roots = type.equals("TENANT") ? Set.of(d.hq()) : Set.of((UUID[])rs.getArray(5).getArray());
            return new Grant(rs.getObject(1,UUID.class),rs.getString(2),rs.getObject(3,UUID.class),type,roots,
                    Set.of((String[])rs.getArray(6).getArray()),rs.getLong(7));
        },new SqlArrayValue("text",codes.toArray()),d.tenant(),d.product(),member);
    }

    // 被明确点名的任职即使按旧授权尚不合格，也可能正在增授。先在同一快照内批量查保护。
    void checkRequestedMembers(Domain domain, List<UUID> requested) {
        if (requested.isEmpty()) return;
        boolean guarded = jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account_tenant m JOIN iam_account a ON a.account_id=m.account_id
                    CROSS JOIN (SELECT ?::uuid AS product_id) g
                    WHERE m.tenant_id=? AND m.id=ANY(?) AND a.account_type='PERSONAL' AND %s
                )
                """.formatted(GUARDED), Boolean.class, domain.product(), domain.tenant(),
                new SqlArrayValue("uuid", requested.toArray()));
        if (guarded) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    /** 先找满足全部操作的角色，再逐授权核对全部门店。只对去重分页后的任职取展示名。 */
    Map<UUID,String> candidates(Domain d, Map<String,String> kinds, boolean allowSelf, List<UUID> stores,
                                List<UUID> requested, UUID after, int limit) {
        var types = List.of("TENANT","ORG_SUBTREE","ASSIGNED_STORES","OWN_STORES","SELF").stream()
                .filter(type -> allowSelf || !type.equals("SELF"))
                .filter(type -> kinds.values().stream().allMatch(kind -> Grant.supports(type,kind,"TENANT",stores.isEmpty())))
                .toArray();
        if (types.length==0) return Map.of();
        var result = new LinkedHashMap<UUID,String>();
        jdbc.query("""
                WITH RECURSIVE paths(store_id,node_id) AS (
                    SELECT id,id FROM iam_org_node WHERE tenant_id=? AND id=ANY(?)
                    UNION ALL
                    SELECT p.store_id,n.parent_id FROM paths p JOIN iam_org_node n
                      ON n.tenant_id=? AND n.id=p.node_id WHERE n.parent_id IS NOT NULL
                ), qualified AS (
                    SELECT tenant_id,product_id,role_id FROM iam_role_permission
                    WHERE tenant_id=? AND product_id=? AND permission_code=ANY(?)
                    GROUP BY tenant_id,product_id,role_id HAVING count(*)=?
                ), page AS (
                    SELECT DISTINCT g.membership_id,g.tenant_id,g.product_id
                    FROM qualified JOIN iam_member_grant g USING(tenant_id,product_id,role_id)
                    JOIN iam_role_domain d USING(tenant_id,product_id,role_id)
                    JOIN iam_access_role r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                    JOIN iam_account_tenant m ON m.tenant_id=g.tenant_id AND m.id=g.membership_id
                    JOIN iam_account a ON a.account_id=m.account_id
                    WHERE g.revoked_at IS NULL AND r.status='ACTIVE' AND d.scope_type::text=ANY(?)
                      AND m.status='ACTIVE' AND a.status='ACTIVE' AND a.account_type='PERSONAL'
                      AND (?::uuid IS NULL OR g.membership_id>?) AND (? OR g.membership_id=ANY(?))
                      AND (? OR d.scope_type='TENANT' OR (
                          SELECT count(DISTINCT store_id) FROM paths
                          WHERE (d.scope_type='ORG_SUBTREE' OR node_id=store_id) AND node_id IN (%s)
                      )=?)
                    ORDER BY g.membership_id LIMIT ?
                )
                SELECT m.id,%s,%s FROM page g
                JOIN iam_account_tenant m ON m.tenant_id=g.tenant_id AND m.id=g.membership_id
                JOIN iam_account a ON a.account_id=m.account_id ORDER BY m.id
                """.formatted(ROOTS,MemberDisplayName.SQL,GUARDED), rs -> {
            if (rs.getBoolean(3)) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            result.put(rs.getObject(1,UUID.class),MemberDisplayName.fromLabel(rs.getString(2)));
        },d.tenant(),new SqlArrayValue("uuid",stores.toArray()),d.tenant(),
                d.tenant(),d.product(),new SqlArrayValue("text",kinds.keySet().toArray()),kinds.size(),
                new SqlArrayValue("text",types),after,after,requested.isEmpty(),new SqlArrayValue("uuid",requested.toArray()),
                stores.isEmpty(),stores.size(),limit);
        return result;
    }

    /** 候选只核能力，允许资格码。交互仅取实际客户端可执行码。作业按原授权复核，不以作业身份获得新权限。 */
    Map<String,String> operations(Domain d, List<String> codes, String client, boolean candidate) {
        var result = new java.util.HashMap<String,String>();
        jdbc.query("""
                SELECT permission_code,scope_kind FROM iam_permission
                WHERE product_id=? AND status='ACTIVE' AND permission_code=ANY(?)
                  AND (? OR NOT qualification AND (?::text IS NULL OR ?=ANY(clients)))
                """, rs -> { result.put(rs.getString(1),rs.getString(2)); },
                d.product(),new SqlArrayValue("text",codes.toArray()),candidate,client,client);
        return result;
    }
}
