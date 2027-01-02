package com.iam.org.affiliation;

import java.util.UUID;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Request;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.org.impact.ImpactAudit;
import com.iam.org.affiliation.MemberDirectory.Session;
import com.iam.org.affiliation.MemberDirectory.View;
import com.iam.org.command.NodeImpact;
import com.iam.org.impact.AffiliationImpact;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.token.AuthorizationChanges;
import com.iam.token.AuthorizationChanges.Impact;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AffiliationService {
    public static final String ASSIGN = "member.assign";
    private record Plan(Affiliations before, NodeImpact impact) {}

    private final AuthorizationChanges changes;
    private final JdbcTemplate jdbc;
    private final MemberDirectory directory;
    private final AffiliationImpact impact;
    private final GrantScope grants;
    private final CommandAudit audit;

    public AffiliationService(JdbcTemplate jdbc, MemberDirectory directory, AffiliationImpact impact,
                              CommandAudit audit, AuthorizationChanges changes, GrantScope grants) {
        this.grants = grants;
        this.changes = changes;
        this.jdbc = jdbc;
        this.directory = directory;
        this.impact = impact;
        this.audit = audit;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public NodeImpact preview(Session session, UUID member, Affiliations after) {
        View view = directory.authorize(session, ASSIGN, null);
        return plan(view, member, after).impact();
    }

    public Result<Receipt> replace(Session session, UUID member, Affiliations after, Long expected, UUID requestId) {
        AuthStateTransactions.requireOutsideTransaction();
        var actor = session.workspace().actor();
        var request = new Request(requestId, actor, ASSIGN, member, null);
        return changes.execute(actor.tenantId(), guard -> {
            View view = directory.authorize(session, ASSIGN, member);
            if (expected != null && expected != view.policy()) {
                throw new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
            }
            Plan plan = plan(view, member, after);
            long revision = view.policy();
            var impact = new Impact(actor.tenantId(), false, plan.impact().targets());
            if (!plan.before().equals(after)) {
                UUID tenant = actor.tenantId();
                guard.require(impact);
                jdbc.update("DELETE FROM iam_member_node WHERE tenant_id=? AND membership_id=?", tenant, member);
                jdbc.update("""
                        INSERT INTO iam_member_node(tenant_id,membership_id,node_id,relation)
                        SELECT ?,?,node_id,relation FROM (
                            SELECT unnest(?) AS node_id,'BELONG' AS relation
                            UNION ALL
                            SELECT unnest(?),'MANAGE'
                        ) links
                        """, tenant, member, new SqlArrayValue("uuid", after.belong().toArray()),
                        new SqlArrayValue("uuid", after.manage().toArray()));
                revision = jdbc.queryForObject("""
                        UPDATE iam_org_state SET policy_revision=policy_revision+1 WHERE tenant_id=?
                        RETURNING policy_revision
                        """, Long.class, tenant);
            }
            var affected = JsonNodeFactory.instance.objectNode().put("policy_revision", revision)
                    .put("affected_members", plan.impact().affectedMembers())
                    .put("affected_stores", plan.impact().affectedStores());
            ImpactAudit.success(audit, request, member, view.policy(), revision, plan.before().summary(),
                    after.summary(), affected, impact.targets());
            return new Result<>(new Receipt(member, revision), revision);
        });
    }

    private Plan plan(View view, UUID member, Affiliations after) {
        var target = directory.target(view, member, true);
        directory.checkNodes(view, target.affiliations(), after);
        grants.checkAffiliations(view, member, target.affiliations(), after);
        return new Plan(target.affiliations(), impact.calculate(view.scope().tenantId(), member, target.name(),
                view.policy(), target.affiliations(), after));
    }
}
