package com.iam.rbac.management;

import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Request;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.org.impact.ImpactAudit;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.affiliation.MemberDirectory.Session;
import com.iam.org.affiliation.MemberDirectory.View;
import com.iam.org.command.NodeImpact;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.rbac.management.Changes.*;
import com.iam.token.AuthorizationChanges;
import com.iam.token.AuthorizationChanges.Impact;
import com.iam.token.AuthorizationChanges.Target;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import static com.iam.common.v2.CommandConflict.Code.VERSION_CONFLICT;
import static com.iam.rbac.management.RoleDirectory.denied;

@Service
public class PolicyCommands {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final AuthorizationChanges changes;
    private final JdbcTemplate jdbc;
    private final MemberDirectory members;
    private final RoleChanges roles;
    private final GrantChanges grants;
    private final PolicyImpact impact;
    private final CommandResults results;
    private final CommandAudit audit;

    public PolicyCommands(JdbcTemplate jdbc, MemberDirectory members, RoleChanges roles, GrantChanges grants,
                          PolicyImpact impact, CommandResults results, CommandAudit audit, AuthorizationChanges changes) {
        this.changes = changes;
        this.jdbc = jdbc;
        this.members = members;
        this.roles = roles;
        this.grants = grants;
        this.impact = impact;
        this.results = results;
        this.audit = audit;
    }

    private static String permission(Change change) {
        return switch (change) {
            case GrantCreate ignored -> "grant.assign";
            case Nodes ignored -> "grant.assign";
            case Revoke ignored -> "grant.revoke";
            default -> action(change); // 专用管理员动作独立于可委派的 role.read。
        };
    }

    public static String action(Change change) {
        return switch (change) {
            case Create ignored -> "role.create";
            case Edit ignored -> "role.update";
            case Domain ignored -> "role.domain";
            case Delegation ignored -> "role.delegation";
            case GrantCreate ignored -> "grant.create";
            case Nodes ignored -> "grant.update";
            case Revoke ignored -> "grant.revoke";
        };
    }

    private UUID member(UUID tenant, UUID target, Change change) {
        if (change instanceof GrantCreate) return target;
        if (change instanceof Nodes || change instanceof Revoke) return grants.holder(tenant, target);
        return null;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public NodeImpact preview(Session session, UUID target, Change change) {
        View view = members.authorize(session, permission(change), null);
        UUID member = member(view.scope().tenantId(), target, change);
        if (member == null) return impact.role(view.policy(), roles.plan(view, target, change, null));
        return impact.grant(view.policy(), grants.plan(view, member, target, change, null));
    }

    public Result<Receipt> write(Session session, UUID target, Change change, Long expected, Long policy,
                                 UUID key, UUID requestId) {
        return changes.execute(session.workspace().actor().tenantId(),
                guard -> writeLocked(session, target, change, expected, policy, key, requestId, guard));
    }

    private Result<Receipt> writeLocked(Session session, UUID target, Change change, Long expected, Long policy,
                                        UUID key, UUID requestId, AuthorizationChanges.Guard guard) {
        var actor = session.workspace().actor();
        UUID tenant = actor.tenantId();
        UUID member = member(tenant, target, change);
        var view = members.authorize(session, permission(change), member == null ? actor.membershipId() : member,
                products(tenant, target, change));
        if (member == null && !view.admin()) throw denied();
        Request request = new Request(requestId, actor, action(change), target, key);
        Receipt receipt;
        if (change instanceof GrantCreate || change instanceof Create) {
            if (key == null) throw com.iam.org.command.NodeChange.invalid();
            String principal = tenant + ":" + actor.accountId() + ":" + actor.membershipId();
            String operation = request.action() + ":" + target;
            byte[] digest;
            try {
                digest = JSON.writeValueAsBytes(new Object[]{session.workspace().contextVersion(), session.roleId(), policy, change});
            } catch (JsonProcessingException impossible) {
                throw new IllegalStateException(impossible);
            }
            var result = results.execute(principal, operation, key, digest,
                    () -> apply(guard, request, view, member, change, null, policy));
            receipt = result.receipt();
            if (result.replay()) {
                guard.replayed();
                if (member != null) members.target(view, member, false);
                var summary = JSON.createObjectNode().put("replay", true).put("policy_revision", view.policy());
                if (change instanceof GrantCreate grant) {
                    summary.put("product_id", grant.key().productId().toString()).put("membership_id", member.toString());
                }
                audit.success(request, receipt.resourceId(), null, receipt.revision(), null, null, summary);
            }
        } else {
            if (expected == null) throw com.iam.org.command.NodeChange.invalid();
            receipt = apply(guard, request, view, member, change, expected, policy);
        }
        long revision = jdbc.queryForObject("SELECT policy_revision FROM iam_org_state WHERE tenant_id=?", Long.class, tenant);
        return new Result<>(receipt, revision);
    }

    private Receipt apply(AuthorizationChanges.Guard guard, Request request, View view, UUID member, Change change, Long expected, Long policy) {
        if (policy != null && policy != view.policy()) throw new CommandConflict(VERSION_CONFLICT);
        Receipt receipt;
        boolean changed;
        ObjectNode before;
        ObjectNode after;
        UUID auditProduct = change instanceof Domain domain ? domain.productId() : null;
        java.util.List<Target> affected = java.util.List.of();
        if (member == null) {
            var plan = roles.plan(view, request.target(), change, expected);
            changed = plan.changed();
            before = plan.before() == null ? null : JSON.valueToTree(plan.previous() == null ? plan.before() : plan.previous());
            if (plan.affectsAccess()) {
                UUID product = change instanceof Domain domain ? domain.productId()
                        : change instanceof Delegation ? com.iam.org.affiliation.GrantScope.IAM : null;
                var impact = new Impact(plan.tenant(), false, changes.role(plan.tenant(), plan.id(), product));
                guard.require(impact);
                affected = impact.targets();
            }
            receipt = roles.apply(plan);
            after = JSON.valueToTree(change instanceof Delegation ? change : roles.state(view, receipt.resourceId()));
        } else {
            var plan = grants.plan(view, member, request.target(), change, expected);
            // 原样保存也需要归入业务产品，不能从重登清单推断操作所属域。
            auditProduct = plan.product();
            changed = plan.changed();
            before = plan.before() == null ? null : JSON.valueToTree(plan.before().grant());
            if (changed) {
                affected = java.util.List.of(new Target(member, plan.product()));
                guard.require(new Impact(plan.tenant(), false, affected));
            }
            receipt = grants.apply(plan);
            after = plan.after() == null ? JSON.createObjectNode().put("revoked", true)
                    : JSON.<ObjectNode>valueToTree(plan.after().grant()).put("revision", receipt.revision());
        }
        if (changed) jdbc.update("UPDATE iam_org_state SET policy_revision=policy_revision+1 WHERE tenant_id=?",
                view.scope().tenantId());
        var summary = JSON.createObjectNode().put("policy_revision", view.policy() + (changed ? 1 : 0));
        summary.put("affected_members", affected.stream().map(Target::member).distinct().count());
        if (member != null) summary.put("membership_id", member.toString());
        if (auditProduct != null) summary.put("product_id", auditProduct.toString());
        var sample = summary.putArray("affected_sample");
        affected.stream().limit(20).forEach(t -> sample.addObject().put("membership_id", t.member().toString())
                .put("product_id", t.product().toString()));
        ImpactAudit.success(audit, request, receipt.resourceId(), expected, receipt.revision(),
                before, after, summary, affected);
        return receipt;
    }

    // 先定位产品，再按账号、租户、订阅、组织状态、任职的顺序加锁。锁内按对象版本复核。
    private Set<UUID> products(UUID tenant, UUID target, Change change) {
        var ids = new HashSet<UUID>();
        switch (change) {
            case Create create -> create.domains().forEach(d -> ids.add(d.productId()));
            case Domain domain -> ids.add(domain.productId());
            case GrantCreate grant -> ids.add(grant.key().productId());
            case Delegation config -> config.assignableRoles().forEach(k -> ids.add(k.productId()));
            case Edit edit -> ids.addAll(jdbc.queryForList(
                    "SELECT product_id FROM iam_role_domain WHERE tenant_id=? AND role_id=?", UUID.class, tenant, target));
            default -> ids.addAll(jdbc.queryForList(
                    "SELECT product_id FROM iam_member_grant WHERE tenant_id=? AND id=?", UUID.class, tenant, target));
        }
        return ids;
    }
}
