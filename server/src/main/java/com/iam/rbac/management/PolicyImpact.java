package com.iam.rbac.management;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.iam.org.affiliation.GrantScope.Entry;
import com.iam.org.affiliation.MemberDisplayName;
import com.iam.org.command.NodeImpact;
import com.iam.rbac.management.Changes.Delegation;
import com.iam.rbac.management.Changes.Domain;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

import static com.iam.org.affiliation.GrantScope.IAM;

@Component
class PolicyImpact {
    private final JdbcTemplate jdbc;

    PolicyImpact(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    NodeImpact role(long policy, RoleChanges.Plan plan) {
        if (!plan.affectsAccess()) return none(policy);
        UUID product = plan.change() instanceof Domain domain ? domain.productId()
                : plan.change() instanceof Delegation ? IAM : null;
        return jdbc.query("""
                WITH RECURSIVE chosen AS (
                    SELECT g.membership_id, d.scope_type, ARRAY(SELECT node_id FROM iam_grant_node n
                        WHERE n.tenant_id=g.tenant_id AND n.grant_id=g.id AND n.purpose='USE') AS nodes
                    FROM iam_member_grant g JOIN iam_role_domain d USING(tenant_id,role_id,product_id)
                    JOIN iam_account_tenant m ON m.tenant_id=g.tenant_id AND m.id=g.membership_id
                    WHERE g.tenant_id=? AND g.role_id=? AND (?::uuid IS NULL OR g.product_id=?)
                    AND g.revoked_at IS NULL AND m.status<>'REMOVED'
                ),
                """ + STORES + """
                , people AS (SELECT DISTINCT membership_id FROM chosen)
                SELECT (SELECT count(*) FROM people), (SELECT count(*) FROM stores), sample.*
                FROM (VALUES (1)) anchor LEFT JOIN (
                    SELECT m.id, %s AS label FROM people p JOIN iam_account_tenant m ON m.id=p.membership_id
                    JOIN iam_account a USING(account_id) ORDER BY m.id LIMIT 20
                ) sample ON true ORDER BY sample.id
                """.formatted(MemberDisplayName.SQL), rs -> {
            rs.next();
            long count = rs.getLong(1);
            long stores = rs.getLong(2);
            var samples = new ArrayList<NodeImpact.Sample>();
            do {
                UUID member = rs.getObject(3, UUID.class);
                if (member != null) samples.add(new NodeImpact.Sample(member,
                        MemberDisplayName.fromLabel(rs.getString(4)), List.of(plan.id())));
            } while (rs.next());
            return new NodeImpact(policy, count, stores, count > 0, samples);
        }, plan.tenant(), plan.id(), product, product, plan.tenant(), plan.tenant(), plan.tenant(), plan.tenant(), plan.tenant(), plan.tenant());
    }

    NodeImpact grant(long policy, GrantChanges.Plan plan) {
        if (!plan.changed()) return none(policy);
        Entry first = plan.before() == null ? plan.after() : plan.before();
        Entry second = plan.after() == null ? first : plan.after();
        long stores = jdbc.queryForObject("""
                WITH RECURSIVE chosen(membership_id,scope_type,nodes) AS (
                    VALUES (?::uuid,?::iam_range_kind,?::uuid[]),(?::uuid,?::iam_range_kind,?::uuid[])
                ),
                """ + STORES + " SELECT count(*) FROM stores", Long.class,
                plan.member(), first.scope(), new SqlArrayValue("uuid", first.grant().useNodeIds().toArray()),
                plan.member(), second.scope(), new SqlArrayValue("uuid", second.grant().useNodeIds().toArray()),
                plan.tenant(), plan.tenant(), plan.tenant(), plan.tenant(), plan.tenant(), plan.tenant());
        return new NodeImpact(policy, 1, stores, true, List.of(
                new NodeImpact.Sample(plan.member(), plan.name(), List.of(first.grant().roleId()))));
    }

    private static NodeImpact none(long policy) {
        return new NodeImpact(policy, 0, 0, false, List.of());
    }

    // 预览按变更前后覆盖范围的并集计数，分支和门店去重后再递归，避免对每位持有人展开全树。
    private static final String STORES = """
            paths AS (
                SELECT id AS leaf,id,parent_id,tenant_id FROM iam_org_node
                WHERE tenant_id=? AND id IN (SELECT unnest(nodes) FROM chosen WHERE scope_type='ORG_SUBTREE')
                UNION ALL
                SELECT p.leaf,n.id,n.parent_id,n.tenant_id FROM paths p
                JOIN iam_org_node n ON n.tenant_id=p.tenant_id AND n.id=p.parent_id
            ), roots AS (
                SELECT unnest(nodes) AS id FROM chosen WHERE scope_type<>'ORG_SUBTREE'
                UNION
                SELECT p.leaf FROM chosen c JOIN iam_member_node l ON l.membership_id=c.membership_id
                  JOIN paths p ON p.id=l.node_id AND p.leaf=ANY(c.nodes)
                  WHERE l.tenant_id=? AND l.relation='MANAGE' AND c.scope_type='ORG_SUBTREE'
                UNION
                SELECT l.node_id FROM chosen c JOIN iam_member_node l ON l.membership_id=c.membership_id
                  JOIN iam_org_node n ON n.id=l.node_id AND l.tenant_id=n.tenant_id
                  WHERE l.tenant_id=? AND cardinality(c.nodes)=0 AND (
                    (c.scope_type='ORG_SUBTREE' AND l.relation='MANAGE')
                    OR (c.scope_type IN ('OWN_STORES','SELF') AND l.relation='BELONG' AND n.kind='STORE'))
                UNION
                SELECT id FROM iam_org_node WHERE tenant_id=? AND kind='HQ'
                  AND EXISTS (SELECT FROM chosen WHERE scope_type='TENANT')
            ), covered AS (
                SELECT id,kind FROM iam_org_node WHERE tenant_id=? AND id IN (SELECT id FROM roots)
                UNION
                SELECT n.id,n.kind FROM covered p JOIN iam_org_node n ON p.id=n.parent_id WHERE n.tenant_id=?
            ), stores AS (SELECT id FROM covered WHERE kind='STORE')
            """;
}
