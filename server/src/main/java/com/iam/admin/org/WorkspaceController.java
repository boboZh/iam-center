package com.iam.admin.org;

import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.iam.admin.bff.AdminWorkspace;
import com.iam.auth.WorkspaceSessions;
import com.iam.auth.WorkspaceSessions.Selection;
import com.iam.auth.WorkspaceSessions.State;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.org.affiliation.MemberCursor;
import com.iam.org.query.NodeQueryService.StaleCursor;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.*;

import static com.iam.admin.org.MemberAccessController.*;
import static com.iam.admin.org.WorkspaceAccess.denied;
import static com.iam.org.affiliation.GrantScope.IAM;
import static com.iam.org.command.NodeChange.id;
import static com.iam.org.command.NodeChange.invalid;

@RestController
@RequestMapping(value="/api/v2", produces=MediaType.APPLICATION_JSON_VALUE)
@Transactional(readOnly=true, isolation=Isolation.REPEATABLE_READ)
public class WorkspaceController {
    private final AdminWorkspace sessions;
    private final WorkspaceSessions workspaces;
    private final WorkspaceAccess access;
    private final JdbcTemplate jdbc;
    private final ContentNegotiationManager negotiation;
    private final MemberCursor<List<?>> cursors;

    public WorkspaceController(AdminWorkspace sessions, WorkspaceSessions workspaces, WorkspaceAccess access,
                               JdbcTemplate jdbc, ContentNegotiationManager negotiation, Clock clock) {
        this.sessions = sessions;
        this.workspaces = workspaces;
        this.access = access;
        this.jdbc = jdbc;
        this.negotiation = negotiation;
        cursors = new MemberCursor<>(clock,"iam:workspace:v2");
    }

    private record Option(Selection selection, String tenantName, String roleName) {
        Map<String,Object> display() {
            var result = new HashMap<String,Object>();
            result.put("entry",selection.role()==null ? "TENANT_ADMIN" : "DELEGATE");
            result.put("tenant_id",selection.tenant());
            result.put("tenant_name",tenantName);
            if (selection.role()!=null) {
                result.put("role_id",selection.role());
                result.put("role_name",roleName);
            }
            return result;
        }
    }

    private List<Option> options(State state, UUID tenant, UUID role, UUID after, int limit) {
        if (state.ssoHash()==null) {
            var selected = state.selected();
            if (role!=null || tenant!=null && !selected.tenant().equals(tenant)) throw denied();
            return List.of(new Option(selected,jdbc.queryForObject(
                    "SELECT left(tenant_name,100) FROM iam_tenant WHERE tenant_id=?",String.class,selected.tenant()),null));
        }
        return jdbc.query("""
                SELECT t.tenant_id,left(t.tenant_name,100),m.id,r.id,r.name,g.id,z.authz_version
                FROM iam_account_tenant m JOIN iam_tenant t USING(tenant_id)
                JOIN iam_member_grant g ON g.tenant_id=m.tenant_id AND g.membership_id=m.id
                JOIN iam_access_role r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                JOIN iam_role_domain d ON d.tenant_id=g.tenant_id AND d.role_id=g.role_id AND d.product_id=g.product_id
                JOIN iam_authz_state z ON z.tenant_id=g.tenant_id AND z.membership_id=m.id AND z.product_id=g.product_id
                WHERE m.account_id=? AND m.iam_role='MEMBER' AND t.status='ACTIVE' AND m.status='ACTIVE'
                  AND r.status='ACTIVE' AND g.revoked_at IS NULL AND g.product_id=? AND d.scope_type<>'SELF'
                  AND (?::uuid IS NULL OR (t.tenant_id=? AND r.id=?)) AND (?::uuid IS NULL OR g.id>?)
                  AND EXISTS(SELECT FROM iam_role_permission p WHERE p.tenant_id=g.tenant_id
                      AND p.role_id=r.id AND p.product_id=g.product_id)
                ORDER BY g.id LIMIT ?
                """,(rs,i) -> new Option(new Selection(rs.getObject(1,UUID.class),rs.getObject(3,UUID.class),
                rs.getObject(4,UUID.class),rs.getObject(6,UUID.class),rs.getLong(7)),rs.getString(2),rs.getString(5)),
                state.account(),IAM,tenant,tenant,role,after,after,limit);
    }

    private ResponseEntity<?> response(HttpServletRequest request, Object value) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header("X-CSRF-Token",sessions.csrf(request)).body(value);
    }

    @GetMapping("/workspace/choices")
    public ResponseEntity<?> choices(HttpServletRequest request) {
        parameters(request,Set.of("limit","cursor"));
        var state = sessions.read(request);
        String count = request.getParameter("limit");
        if (count!=null && !count.matches("[1-9][0-9]?|100")) throw invalid();
        int limit = count==null ? 30 : Integer.parseInt(count);
        String cursor = request.getParameter("cursor");
        var binding = List.of(state.id(),state.account(),state.context(),limit);
        var page = options(state,null,null,cursor==null ? null : cursors.read(cursor,binding),limit+1);
        var result = new HashMap<String,Object>();
        if (page.size()>limit) result.put("next_cursor",cursors.issue(page.get(limit-1).selection().grant(),binding));
        result.put("items",page.stream().limit(limit).map(Option::display).toList());
        result.put("context_version",Long.toString(state.context()));
        return response(request,result);
    }

    private Map<String,Object> describe(State state, Option option) {
        var result = option.display();
        result.put("context_version",Long.toString(state.context()));
        result.put("available_actions",access.actions(state));
        return result;
    }

    @GetMapping("/workspace")
    public ResponseEntity<?> current(HttpServletRequest request) {
        parameters(request,Set.of());
        var state = sessions.read(request);
        var selected = state.selected();
        if (selected==null) throw new BusinessException(ErrorCode.NOT_FOUND);
        var option = options(state,selected.tenant(),selected.role(),null,1).stream().findFirst()
                .orElseThrow(WorkspaceAccess::denied);
        if (!option.selection().equals(selected)) throw denied();
        return response(request,describe(state,option));
    }

    @PutMapping(value="/workspace",consumes=MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> select(HttpServletRequest request, HttpServletResponse out) {
        var state = sessions.read(request);
        var version = header(request,"X-Context-Version");
        if (!version.matches("[1-9][0-9]{0,18}")) throw invalid();
        UUID key = id(header(request,"Idempotency-Key"));
        var input = body(request,out,negotiation);
        boolean personal = state.ssoHash()!=null;
        if (input.size()!=(personal ? 2 : 1)) throw invalid();
        UUID tenant = id(input.path("tenant_id").textValue());
        UUID role = personal ? id(input.path("role_id").textValue()) : null;
        var option = options(state,tenant,role,null,1).stream().findFirst().orElseThrow(WorkspaceAccess::denied);
        return response(request,workspaces.select(request,state,option.selection(),version,key,next -> describe(next,option)));
    }

    @GetMapping("/tenants/{tenant}/products")
    public ResponseEntity<?> products(@PathVariable String tenant, HttpServletRequest request) {
        parameters(request,Set.of());
        var session = session(access,request,tenant,false);
        UUID target = id(tenant);
        var products = jdbc.query("""
                SELECT product_id,code,name,catalog_version FROM (
                    SELECT d.product_id,'IAM_MANAGEMENT' AS code,'公共管理' AS name,d.catalog_version,0 AS priority
                    FROM iam_permission_domain d WHERE d.product_id=?
                    UNION ALL
                    SELECT p.id,p.product_code,left(p.product_name,100),coalesce(d.catalog_version,1),1
                    FROM iam_tenant_subscription s JOIN iam_product p ON p.id=s.product_id
                    LEFT JOIN iam_permission_domain d ON d.business_product_id=p.id
                    WHERE s.tenant_id=? AND p.status='ACTIVE' AND s.status='ACTIVE' AND s.starts_at<=statement_timestamp()
                      AND (s.expires_at IS NULL OR s.expires_at>statement_timestamp()) AND (?::uuid IS NULL OR EXISTS (
                          SELECT FROM iam_delegated_role x WHERE x.tenant_id=s.tenant_id AND x.source_role_id=? AND x.product_id=p.id))
                ) products ORDER BY priority,product_id LIMIT 101
                """,(rs,i) -> Map.of("product_id",rs.getObject(1,UUID.class),"product_code",rs.getString(2),
                    "name",rs.getString(3),"kind",IAM.equals(rs.getObject(1,UUID.class)) ? "IAM_MANAGEMENT" : "BUSINESS_PRODUCT",
                    "catalog_version",rs.getLong(4)),IAM,target,session.roleId(),session.roleId());
        if (products.size()>100) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        Long policy = jdbc.queryForObject("SELECT policy_revision FROM iam_org_state WHERE tenant_id=?",Long.class,target);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).header("X-Policy-Revision",policy.toString())
                .body(Map.of("items",products));
    }

    @ExceptionHandler({CommandConflict.class,StaleCursor.class})
    ResponseEntity<ApiError> conflict(RuntimeException failure,HttpServletRequest request) {
        return conflictResponse(failure,request);
    }
}
