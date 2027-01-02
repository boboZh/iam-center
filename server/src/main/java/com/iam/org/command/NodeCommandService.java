package com.iam.org.command;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Actor;
import com.iam.audit.v2.CommandAudit.Request;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.infrastructure.command.CommandResults;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.org.impact.ImpactAudit;
import com.iam.org.command.NodeTree.Node;
import org.springframework.dao.DuplicateKeyException;
import com.iam.token.AuthorizationChanges;
import com.iam.token.AuthorizationChanges.Impact;
import com.iam.token.AuthorizationChanges.Target;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import static com.iam.common.v2.CommandConflict.Code.REQUEST_CONFLICT;
import static com.iam.common.v2.CommandConflict.Code.VERSION_CONFLICT;
import static com.iam.org.command.NodeChange.invalid;

@Service
public class NodeCommandService {
    // 使用工作区认证所得身份定位锁。锁内回调须复核会话、上下文和该动作的单条授权。
    public record Workspace(Actor actor, String contextVersion, Function<String, Set<UUID>> requireRoots) {}
    public record Result(Receipt receipt, long policyRevision) {}
    private record Versions(long authz, long directory, long policy) {}
    private record Plan(Node before, NodeImpact impact) {}

    private final AuthorizationChanges changes;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate profiles;
    private final CommandResults commands;
    private final CommandAudit audit;
    private final NodeTree tree;

    public NodeCommandService(JdbcTemplate jdbc, AuthorizationChanges changes, PlatformTransactionManager manager,
                              CommandResults commands, CommandAudit audit, NodeTree tree) {
        this.changes = changes;
        this.jdbc = jdbc;
        this.profiles = new TransactionTemplate(manager);
        this.commands = commands;
        this.audit = audit;
        this.tree = tree;
    }

    public Result write(Workspace workspace, Request request, NodeChange change, Long expected, Long policy) {
        AuthStateTransactions.requireOutsideTransaction();
        if (!workspace.actor().equals(request.actor()) || !request.action().equals(change.action())) throw invalid();
        UUID tenant = workspace.actor().tenantId();
        Result result = "org.update".equals(change.action())
                ? profiles.execute(status -> apply(workspace, request, change, expected, policy, null))
                : changes.execute(tenant, guard -> apply(workspace, request, change, expected, policy, guard));
        changes.directory(tenant);
        return result;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public NodeImpact preview(Workspace workspace, UUID id, NodeChange change) {
        if (change.has("kind")) throw invalid();
        Versions state = authorizeIdentity(workspace.actor(), false, false);
        Set<UUID> roots = workspace.requireRoots().apply(change.action());
        return plan(workspace.actor().tenantId(), id, change, roots, state.policy(), null).impact();
    }

    private Result apply(Workspace workspace, Request request, NodeChange change, Long expected, Long policy,
                         AuthorizationChanges.Guard guard) {
        boolean structural = guard != null;
        Actor actor = workspace.actor();
        UUID tenant = actor.tenantId();
        Versions state = authorizeIdentity(actor, true, structural);
        Set<UUID> roots = Set.copyOf(workspace.requireRoots().apply(change.action()));
        if (change.has("kind")) {
            if (request.key() == null || request.target() != null || expected != null) throw invalid();
            return create(workspace, request, change, state, roots, policy, guard);
        }
        if (expected == null || request.target() == null) throw invalid();
        checkPolicy(policy, state.policy());
        jdbc.query("SELECT id FROM iam_org_node WHERE tenant_id=? AND id=? FOR UPDATE",
                row -> {}, tenant, request.target());
        Plan plan = plan(tenant, request.target(), change, roots, state.policy(), expected);
        Node before = plan.before();
        if (change.sameStructure(before)) {
            record(request, before, before, state, 0, 0, List.of());
            return new Result(new Receipt(before.id(), before.revision()), state.policy());
        }
        if (!structural && before.store()) {
            try {
                tree.editStore(tenant, before, change);
            } catch (DuplicateKeyException duplicateCode) {
                throw new CommandConflict(REQUEST_CONFLICT);
            }
        }

        var impact = new Impact(tenant, structural, plan.impact().targets());
        if (structural) guard.require(impact);
        Versions next = advance(tenant, structural, policy);
        String column = change.has("parent_id") ? "parent_id" : change.has("status") ? "status" : "name";
        Object value = change.has("parent_id") ? change.parent() : change.merge(column, before.name());
        int count = jdbc.update("UPDATE iam_org_node SET " + column + """
                =?, directory_version=?, revision=revision+1 WHERE tenant_id=? AND id=? AND revision=?
                """, value, next.directory(), tenant, before.id(), expected);
        if (count != 1) throw new CommandConflict(VERSION_CONFLICT);
        Node after = tree.read(tenant, before.id(), roots).node();
        record(request, before, after, next, plan.impact().affectedMembers(), plan.impact().affectedStores(),
                impact.targets());
        return new Result(new Receipt(after.id(), after.revision()), next.policy());
    }

    private Result create(Workspace workspace, Request request, NodeChange change, Versions state,
                          Set<UUID> roots, Long policy, AuthorizationChanges.Guard guard) {
        Actor actor = workspace.actor();
        UUID tenant = actor.tenantId();
        String principal = tenant + ":" + actor.accountId() + ":" + actor.membershipId();
        String operation = "POST /api/v2/tenants/" + tenant + "/nodes";
        var result = commands.execute(principal, operation, request.key(), change.canonical(workspace.contextVersion(), policy),
                () -> {
                    checkPolicy(policy, state.policy());
                    var parent = tree.read(tenant, change.parent(), roots);
                    parent.checkParent(null);
                    if (parent.ids().size() > 32) throw invalid();
                    var impact = new Impact(tenant, true, changes.newBranch(tenant, parent.ids()));
                    guard.require(impact);
                    Versions next = advance(tenant, true, state.policy());
                    UUID id;
                    try {
                        id = tree.create(tenant, change, next.directory());
                    } catch (DuplicateKeyException duplicateCode) {
                        throw new CommandConflict(REQUEST_CONFLICT);
                    }
                    Node created = tree.read(tenant, id, roots).node();
                    long members = impact.targets().stream().map(Target::member).distinct().count();
                    record(request, null, created, next, members, created.store() ? 1 : 0, impact.targets());
                    return new Receipt(id, created.revision());
                });
        if (result.replay()) {
            guard.replayed();
            // 回执不替代当前授权。调区后不能借旧请求获得已不可见对象的标识。
            tree.read(tenant, change.parent(), roots);
            tree.read(tenant, result.receipt().resourceId(), roots);
            audit.success(request, result.receipt().resourceId(), null, result.receipt().revision(), null, null,
                    JsonNodeFactory.instance.objectNode().put("replay", true).put("policy_revision", state.policy()));
        }
        return new Result(result.receipt(), result.replay() ? state.policy() : state.policy() + 1);
    }

    private Plan plan(UUID tenant, UUID id, NodeChange change, Set<UUID> roots, long policy, Long expected) {
        var source = tree.read(tenant, id, roots);
        Node node = source.node();
        change.checkKind(node.kind());
        if (expected != null && node.revision() != expected) throw new CommandConflict(VERSION_CONFLICT);
        if ("ARCHIVED".equals(node.status())) throw invalid();
        NodeTree.Path destination = null;
        if (change.has("parent_id")) {
            if (node.parent() == null) throw invalid();
            tree.read(tenant, node.parent(), roots);
            destination = tree.read(tenant, change.parent(), roots);
            destination.checkParent(id);
        }
        if (change.has("status") && node.parent() == null) throw invalid();
        return new Plan(node, NodeImpact.calculate(jdbc, tenant, policy, source, destination, change, roots));
    }

    // 结构写独占状态行后再读树。资料写只取 KEY SHARE，与其他资料写的非键更新兼容。
    // 在对象锁和校验之后才分配目录序号，避免等待单店时占用全租户的目录计数器。
    private Versions authorizeIdentity(Actor actor, boolean write, boolean structural) {
        String share = write ? " FOR SHARE" : "";
        requireActive("SELECT 1 FROM iam_account WHERE account_id=? AND status='ACTIVE'" + share, actor.accountId());
        requireActive("SELECT 1 FROM iam_tenant WHERE tenant_id=? AND status='ACTIVE'" + share, actor.tenantId());
        String lock = !write ? "" : structural ? " FOR UPDATE" : " FOR KEY SHARE";
        Versions state = jdbc.query("""
                SELECT org_authz_version, org_directory_version, policy_revision FROM iam_org_state WHERE tenant_id=?
                """ + lock, rs -> {
            if (!rs.next()) throw new BusinessException(ErrorCode.NOT_FOUND);
            return new Versions(rs.getLong(1), rs.getLong(2), rs.getLong(3));
        }, actor.tenantId());
        requireActive("""
                SELECT 1 FROM iam_account_tenant WHERE tenant_id=? AND account_id=? AND id=? AND status='ACTIVE'
                """ + share, actor.tenantId(), actor.accountId(), actor.membershipId());
        return state;
    }

    private void requireActive(String sql, Object... args) {
        if (jdbc.queryForList(sql, Integer.class, args).isEmpty()) throw new BusinessException(ErrorCode.ACCESS_DENIED);
    }

    private Versions advance(UUID tenant, boolean structural, Long policy) {
        String increment = structural ? "org_authz_version=org_authz_version+1, policy_revision=policy_revision+1," : "";
        return jdbc.query("UPDATE iam_org_state SET " + increment + """
                org_directory_version=org_directory_version+1 WHERE tenant_id=? AND (?::bigint IS NULL OR policy_revision=?)
                RETURNING org_authz_version, org_directory_version, policy_revision
                """, rs -> {
            if (!rs.next()) throw new CommandConflict(VERSION_CONFLICT);
            return new Versions(rs.getLong(1), rs.getLong(2), rs.getLong(3));
        }, tenant, policy, policy);
    }

    private static void checkPolicy(Long policy, long actual) {
        if (policy != null && policy != actual) throw new CommandConflict(VERSION_CONFLICT);
    }

    private void record(Request request, Node before, Node after, Versions versions,
                        long members, long stores, List<Target> targets) {
        var affected = JsonNodeFactory.instance.objectNode().put("policy_revision", versions.policy())
                .put("org_authz_version", versions.authz()).put("org_directory_version", versions.directory())
                .put("affected_members", members).put("affected_stores", stores);
        ImpactAudit.success(audit, request, after.id(), before == null ? null : before.revision(), after.revision(),
                before == null ? null : before.summary(), after.summary(), affected, targets);
    }
}
