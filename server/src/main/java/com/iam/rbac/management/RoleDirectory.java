package com.iam.rbac.management;

import java.time.Clock;
import java.util.List;
import java.util.TreeSet;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer;
import com.iam.org.affiliation.MemberCursor;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.affiliation.MemberDirectory.Member;
import com.iam.org.affiliation.MemberDirectory.Session;
import com.iam.org.affiliation.MemberDirectory.View;
import com.iam.org.affiliation.MemberDisplayName;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.rbac.management.Changes.Delegation;
import com.iam.rbac.management.Changes.Domain;
import com.iam.rbac.management.Changes.Key;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import static com.iam.org.affiliation.GrantScope.IAM;

@Service
@Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
public class RoleDirectory {
    public record Role(UUID id, String name, String kind, String status, long revision) {}
    public record Detail(UUID id, String name, String kind, String status, long revision, List<Domain> domains) {}
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Page(List<Role> items, String nextCursor) {}
    private record Binding(View view, UUID product, UUID role, int limit) {}

    private final JdbcTemplate jdbc;
    private final MemberDirectory members;
    private final MemberCursor<Binding> cursors;

    public RoleDirectory(JdbcTemplate jdbc, MemberDirectory members, Clock clock) {
        this.jdbc = jdbc;
        this.members = members;
        cursors = new MemberCursor<>(clock, "iam:role.read:v2");
    }

    // 管理员仍须能找到停订域下的存量角色以撤权或停用。受托人仅可见当前管理角色和白名单业务域。
    private static final String VISIBLE = """
            (? OR (d.role_id=? AND d.product_id=?) OR EXISTS (
                SELECT FROM iam_delegated_role x WHERE x.tenant_id=d.tenant_id AND x.source_role_id=?
                AND x.target_role_id=d.role_id AND x.product_id=d.product_id))
            """;

    public Result<Page> list(Session session, UUID product, int limit, String cursor) {
        View view = members.authorize(session, "role.read", null);
        var binding = new Binding(view, product, null, limit);
        UUID after = cursor == null ? null : cursors.read(cursor, binding);
        UUID tenant = view.scope().tenantId();
        List<Role> rows = jdbc.query("""
                SELECT r.id,r.name,r.kind,r.status,r.revision FROM iam_access_role r
                WHERE r.tenant_id=? AND (?::uuid IS NULL OR (r.name,r.id) >
                     (SELECT name,id FROM iam_access_role WHERE tenant_id=r.tenant_id AND id=?))
                  AND EXISTS (SELECT FROM iam_role_domain d WHERE d.tenant_id=r.tenant_id AND d.role_id=r.id
                  AND (?::uuid IS NULL OR d.product_id=?) AND
                """ + VISIBLE + ") ORDER BY r.name,r.id LIMIT ?", RoleDirectory::role,
                tenant, after, after, product, product, view.admin(), session.roleId(), IAM, session.roleId(), limit + 1);
        String next = rows.size() <= limit ? null : cursors.issue(rows.get(limit - 1).id(), binding);
        return new Result<>(new Page(rows.subList(0, Math.min(rows.size(), limit)), next), view.policy());
    }

    public Result<Detail> read(Session session, UUID id) {
        View view = members.authorize(session, "role.read", null);
        return new Result<>(detail(view, id), view.policy());
    }

    Detail detail(View view, UUID id) {
        UUID tenant = view.scope().tenantId();
        Role role = find(tenant, id);
        var domains = jdbc.query("""
                SELECT d.product_id,d.scope_type,d.template_id,ARRAY(
                    SELECT permission_code FROM iam_role_permission p
                    WHERE p.tenant_id=d.tenant_id AND p.role_id=d.role_id AND p.product_id=d.product_id)
                FROM iam_role_domain d WHERE d.tenant_id=? AND d.role_id=? AND
                """ + VISIBLE + " ORDER BY d.product_id", (rs, i) -> new Domain(rs.getObject(1, UUID.class),
                rs.getString(2), new TreeSet<>(List.of((String[]) rs.getArray(4).getArray())), rs.getObject(3, UUID.class)),
                tenant, id, view.admin(), view.scope().roleId(), IAM, view.scope().roleId());
        if (domains.isEmpty()) throw missing();
        return new Detail(id, role.name(), role.kind(), role.status(), role.revision(), domains);
    }

    public Result<Delegation> delegation(Session session, UUID id) {
        View view = members.authorize(session, "role.read", null);
        if (!view.admin() && !id.equals(session.roleId())) throw denied();
        find(view.scope().tenantId(), id);
        return new Result<>(targets(view.scope().tenantId(), id), view.policy());
    }

    Delegation targets(UUID tenant, UUID id) {
        return new Delegation(jdbc.query("""
                SELECT target_role_id,product_id FROM iam_delegated_role WHERE tenant_id=? AND source_role_id=?
                """, (rs, i) -> new Key(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class)), tenant, id)
                .stream().sorted(java.util.Comparator.comparing(Key::productId).thenComparing(Key::roleId)).toList());
    }

    public Result<MemberDirectory.Page> holders(Session session, UUID id, UUID product, int limit, String cursor) {
        View view = members.authorize(session, "role.holders", null);
        if (!view.admin()) throw denied();
        UUID tenant = view.scope().tenantId();
        find(tenant, id);
        var binding = new Binding(view, product, id, limit);
        UUID after = cursor == null ? null : cursors.read(cursor, binding);
        var rows = jdbc.query("SELECT m.id,m.status,a.phone," + MemberDisplayName.SQL + """
                 FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                 WHERE m.tenant_id=? AND m.status<>'REMOVED' AND a.account_type='PERSONAL'
                   AND (?::uuid IS NULL OR (m.joined_at,m.id) < (SELECT joined_at,id FROM iam_account_tenant
                       WHERE tenant_id=m.tenant_id AND id=?))
                   AND EXISTS (SELECT FROM iam_member_grant g WHERE g.tenant_id=m.tenant_id AND g.membership_id=m.id
                       AND g.role_id=? AND g.revoked_at IS NULL AND (?::uuid IS NULL OR g.product_id=?))
                 ORDER BY m.joined_at DESC,m.id DESC LIMIT ?
                """, (rs, i) -> new Member(rs.getObject(1, UUID.class), MemberDisplayName.fromLabel(rs.getString(4)),
                rs.getString(2), LogSanitizer.maskPhone(rs.getString(3))), tenant, after, after, id, product, product, limit + 1);
        String next = rows.size() <= limit ? null : cursors.issue(rows.get(limit - 1).membershipId(), binding);
        return new Result<>(new MemberDirectory.Page(rows.subList(0, Math.min(limit, rows.size())), next), view.policy());
    }

    Role find(UUID tenant, UUID id) {
        return jdbc.query("SELECT id,name,kind,status,revision FROM iam_access_role WHERE tenant_id=? AND id=?",
                RoleDirectory::role, tenant, id).stream().findFirst().orElseThrow(RoleDirectory::missing);
    }

    private static Role role(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
        return new Role(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3), rs.getString(4), rs.getLong(5));
    }

    static BusinessException missing() { return new BusinessException(ErrorCode.NOT_FOUND); }
    static BusinessException denied() { return new BusinessException(ErrorCode.ACCESS_DENIED); }
}
