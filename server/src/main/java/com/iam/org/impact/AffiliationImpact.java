package com.iam.org.impact;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.iam.org.affiliation.Affiliations;
import com.iam.org.command.NodeImpact;
import com.iam.token.AuthorizationChanges.Target;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

@Component
public class AffiliationImpact {
    private final JdbcTemplate jdbc;

    public AffiliationImpact(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public NodeImpact calculate(UUID tenant, UUID member, String name, long policy,
                                Affiliations before, Affiliations after) {
        if (before.equals(after)) return new NodeImpact(policy, 0, 0, false, List.of());
        // 直接所属和分支管辖对应不同范围策略。分别比较，再按受影响门店去重。
        return jdbc.query("""
                WITH RECURSIVE scope AS (
                    SELECT id,kind,id=ANY(?) AS old_manage,id=ANY(?) AS new_manage
                    FROM iam_org_node WHERE tenant_id=? AND kind='HQ'
                    UNION ALL
                    SELECT n.id,n.kind,s.old_manage OR n.id=ANY(?),s.new_manage OR n.id=ANY(?)
                    FROM scope s JOIN iam_org_node n ON n.parent_id=s.id AND n.tenant_id=?
                ), diff AS (
                    SELECT id,kind,old_manage<>new_manage AS managed,
                           kind='STORE' AND (id=ANY(?))<>(id=ANY(?)) AS owned
                    FROM scope
                ), changed AS (
                    SELECT g.product_id,g.role_id FROM iam_member_grant g
                    JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                    JOIN iam_access_role r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                    WHERE g.tenant_id=? AND g.membership_id=? AND g.revoked_at IS NULL AND r.status='ACTIVE'
                      AND ((d.scope_type='ORG_SUBTREE' AND EXISTS (SELECT FROM diff WHERE managed))
                        OR (d.scope_type IN ('OWN_STORES','SELF') AND EXISTS (SELECT FROM diff WHERE owned)))
                      AND (NOT EXISTS (SELECT FROM iam_grant_node n WHERE n.tenant_id=g.tenant_id
                            AND n.grant_id=g.id AND n.purpose='USE')
                        OR (d.scope_type='ORG_SUBTREE' AND EXISTS (
                            SELECT FROM iam_grant_node n JOIN diff ON diff.id=n.node_id AND diff.managed
                            WHERE n.tenant_id=g.tenant_id AND n.grant_id=g.id AND n.purpose='USE')))
                )
                SELECT count(*) FILTER (WHERE kind='STORE' AND (managed OR owned)),
                       ARRAY(SELECT DISTINCT role_id FROM changed ORDER BY role_id LIMIT 50),
                       ARRAY(SELECT DISTINCT product_id FROM changed)
                FROM diff
                """, rs -> {
            rs.next();
            var roles = List.of((UUID[]) rs.getArray(2).getArray());
            var targets = new ArrayList<Target>();
            for (UUID product : (UUID[]) rs.getArray(3).getArray()) targets.add(new Target(member, product));
            return new NodeImpact(policy, 1, rs.getLong(1), !targets.isEmpty(),
                    List.of(new NodeImpact.Sample(member, name, roles)), targets);
        }, array(before.manage()), array(after.manage()), tenant, array(before.manage()), array(after.manage()),
                tenant, array(before.belong()), array(after.belong()), tenant, member);
    }

    private static SqlArrayValue array(java.util.Set<UUID> ids) {
        return new SqlArrayValue("uuid", ids.toArray());
    }
}
