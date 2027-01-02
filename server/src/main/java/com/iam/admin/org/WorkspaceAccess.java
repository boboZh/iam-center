package com.iam.admin.org;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.iam.admin.bff.AdminWorkspace;
import com.iam.audit.v2.CommandAudit.Actor;
import com.iam.auth.WorkspaceSessions.State;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.org.affiliation.MemberDirectory.Session;
import com.iam.org.command.NodeCommandService.Workspace;
import com.iam.org.query.NodeQueryService.Scope;
import com.iam.rbac.catalog.CatalogDirectory;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import static com.iam.org.affiliation.GrantScope.IAM;

@Component
class WorkspaceAccess implements OrgReadAccess, MemberAccessController.Access, CatalogController.Access {
    private static final List<String> ADMIN = List.of("org.read","org.create","org.update","org.move","org.status",
            "member.read","member.assign","role.read","grant.assign","grant.revoke","role.create","role.update",
            "role.domain","role.delegation","role.holders");
    private final AdminWorkspace sessions;
    private final JdbcTemplate jdbc;

    WorkspaceAccess(AdminWorkspace sessions, JdbcTemplate jdbc) {
        this.sessions = sessions;
        this.jdbc = jdbc;
    }

    static BusinessException denied() { return new BusinessException(ErrorCode.ACCESS_DENIED); }

    @Bean
    NodeWriteController.Access nodeAccess() {
        return (request,version,csrf) -> authenticate(request,version,csrf).workspace();
    }

    @Override
    public Session authenticate(HttpServletRequest request, String version, String csrf) {
        var state = sessions.read(request);
        var s = state.selected();
        if (s==null) throw denied();
        var actor = new Actor(state.account(),s.member(),s.tenant());
        var workspace = new Workspace(actor,Long.toString(state.context()),action -> {
            // 锁内重读身份和版本，禁止使用另一个标签页刚切换的角色。
            if (!state.equals(sessions.read(request)))
                throw new CommandConflict(CommandConflict.Code.ROLE_CONTEXT_CHANGED);
            return roots(state,action);
        });
        return new Session(workspace,state.id(),s.role(),s.version());
    }

    List<String> actions(State state) {
        var s = state.selected();
        if (s.role()==null) return ADMIN;
        return jdbc.queryForList("""
                SELECT p.permission_code FROM iam_role_permission p JOIN iam_permission c USING(product_id,permission_code)
                WHERE p.tenant_id=? AND p.role_id=? AND p.product_id=? AND c.status='ACTIVE'
                AND c.scope_kind='DELEGATED' ORDER BY p.permission_code
                """,String.class,s.tenant(),s.role(),IAM);
    }

    private Set<UUID> roots(State state, String action) {
        var s = state.selected();
        if (!actions(state).contains(action)) throw denied();
        if (jdbc.queryForObject("""
                SELECT EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key='iam:org:authz:'||?::uuid
                  AND operation_id::text IS DISTINCT FROM current_setting('iam.current_guard',true))
                """,Boolean.class,s.tenant())) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        if (s.role()==null) return Set.copyOf(jdbc.queryForList("""
                SELECT id FROM iam_org_node WHERE tenant_id=? AND kind='HQ'
                """,UUID.class,s.tenant()));
        return Set.copyOf(jdbc.queryForList("""
                WITH RECURSIVE explicit AS (
                    SELECT n.node_id FROM iam_grant_node n WHERE n.tenant_id=? AND n.grant_id=? AND n.purpose='USE'
                ), managed AS (
                    SELECT node_id FROM iam_member_node WHERE tenant_id=? AND membership_id=? AND relation='MANAGE'
                ), paths AS (
                    SELECT id AS leaf,id,parent_id,tenant_id FROM iam_org_node
                    WHERE tenant_id=? AND id IN (SELECT node_id FROM explicit)
                    UNION ALL
                    SELECT p.leaf,n.id,n.parent_id,n.tenant_id FROM paths p
                    JOIN iam_org_node n ON n.tenant_id=p.tenant_id AND n.id=p.parent_id
                ),
                domain AS (SELECT scope_type FROM iam_role_domain WHERE tenant_id=? AND role_id=? AND product_id=?)
                SELECT n.id FROM iam_org_node n CROSS JOIN domain d
                WHERE n.tenant_id=? AND CASE d.scope_type
                  WHEN 'TENANT' THEN n.kind='HQ'
                  WHEN 'ORG_SUBTREE' THEN n.id IN (SELECT leaf FROM paths WHERE id IN (SELECT node_id FROM managed))
                     OR (NOT EXISTS(SELECT FROM explicit) AND n.id IN (SELECT node_id FROM managed))
                  WHEN 'OWN_STORES' THEN n.kind='STORE' AND n.id IN
                       (SELECT node_id FROM iam_member_node WHERE tenant_id=n.tenant_id AND membership_id=? AND relation='BELONG')
                       AND (NOT EXISTS(SELECT FROM explicit) OR n.id IN (SELECT node_id FROM explicit))
                  WHEN 'ASSIGNED_STORES' THEN n.kind='STORE' AND n.id IN (SELECT node_id FROM explicit)
                  ELSE false END
                """,UUID.class,s.tenant(),s.grant(),s.tenant(),s.member(),s.tenant(),s.tenant(),s.role(),IAM,s.tenant(),s.member()));
    }

    @Override
    public Scope requireRead(HttpServletRequest request, UUID tenant, String context, String csrf) {
        var state = sessions.read(request);
        var s = state.selected();
        if (s==null || !s.tenant().equals(tenant)) throw denied();
        return new Scope(tenant,state.account(),s.member(),state.id(),s.role(),Long.toString(state.context()),
                s.version(),roots(state,"org.read"));
    }

    @Override
    public CatalogDirectory.Scope requireRead(HttpServletRequest request, UUID tenant, String context, UUID product) {
        var state = sessions.read(request);
        var s = state.selected();
        if (s==null || !s.tenant().equals(tenant) || !actions(state).contains("role.read")) throw denied();
        if (s.role()!=null && !IAM.equals(product) && !jdbc.queryForObject("""
                SELECT EXISTS(SELECT FROM iam_delegated_role WHERE tenant_id=? AND source_role_id=? AND product_id=?)
                """,Boolean.class,tenant,s.role(),product)) throw denied();
        return new CatalogDirectory.Scope(tenant,state.account(),s.member(),state.id(),s.role(),
                Long.toString(state.context()),s.version());
    }
}
