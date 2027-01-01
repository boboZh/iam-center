package com.iam.org.impact;

import java.util.List;
import java.util.UUID;

import com.iam.org.affiliation.Affiliations;
import com.iam.org.command.NodeImpact;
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
        long stores = jdbc.queryForObject("""
                WITH RECURSIVE scope AS (
                    SELECT id,kind,id=ANY(?) AS old_manage,id=ANY(?) AS new_manage
                    FROM iam_org_node WHERE tenant_id=? AND kind='HQ'
                    UNION ALL
                    SELECT n.id,n.kind,s.old_manage OR n.id=ANY(?),s.new_manage OR n.id=ANY(?)
                    FROM scope s JOIN iam_org_node n ON n.parent_id=s.id AND n.tenant_id=?
                )
                SELECT count(*) FROM scope WHERE kind='STORE'
                  AND (old_manage<>new_manage OR (id=ANY(?))<>(id=ANY(?)))
                """, Long.class, array(before.manage()), array(after.manage()), tenant,
                array(before.manage()), array(after.manage()), tenant, array(before.belong()), array(after.belong()));
        return new NodeImpact(policy, 1, stores, true,
                List.of(new NodeImpact.Sample(member, name, List.of())));
    }

    private static SqlArrayValue array(java.util.Set<UUID> ids) {
        return new SqlArrayValue("uuid", ids.toArray());
    }
}
