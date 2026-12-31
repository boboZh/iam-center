package com.iam.org.affiliation;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer;
import com.iam.org.command.NodeCommandService.Workspace;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.org.query.NodeQueryService.Scope;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class MemberDirectory {
    public record Session(Workspace workspace, UUID sessionId, UUID roleId, long authzVersion) {}
    public record Filter(String query, UUID nodeId, UUID roleId, String status, int limit) {}
    record View(Scope scope, boolean admin, long policy, long directory, long structure) {}
    record Binding(View view, Filter filter) {}
    record Target(String name, String status, Affiliations affiliations) {}

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Member(UUID membershipId, String displayName, String status, String phoneMasked) {}
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Page(List<Member> items, String nextCursor) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Detail(UUID membershipId, String displayName, String status, Affiliations affiliations,
                         List<?> grants, long policyRevision) {}

    private final JdbcTemplate jdbc;
    private final NamedParameterJdbcTemplate named;
    private final MemberCursor cursors;

    public MemberDirectory(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.named = new NamedParameterJdbcTemplate(jdbc);
        this.cursors = new MemberCursor(clock);
    }

    // 从同一租户总部逐层带下可见性和有效状态。受托人即使选总部也不自动取得全企身份。
    private static final String TREE = """
            WITH RECURSIVE roots AS (SELECT unnest(:roots) AS id), tree AS (
                SELECT id, id IN (SELECT id FROM roots) AS visible, status='ACTIVE' AS active
                FROM iam_org_node WHERE tenant_id=:tenant AND kind='HQ'
                UNION ALL
                SELECT n.id, t.visible OR n.id IN (SELECT id FROM roots), t.active AND n.status='ACTIVE'
                FROM tree t JOIN iam_org_node n ON n.parent_id=t.id AND n.tenant_id=:tenant
            )
            """;
    private static final String PERSONAL = """
            FROM iam_account_tenant m JOIN iam_account a USING(account_id)
            WHERE m.tenant_id=:tenant AND a.account_type='PERSONAL' AND m.iam_role='MEMBER' AND m.status IN ('ACTIVE','DISABLED')
            """;
    // 完整号码和预读窗口末尾的残段必须识别相同的分组符，避免截断时漏掉前几组。
    private static final String PHONE_SEPARATORS = "\\p{IsWhite_Space}\\p{Pd}\u00ad−.．·()（）/／_";
    private static final String PHONE_GAP = "[" + PHONE_SEPARATORS + "]*+";
    private static final Pattern DISPLAY_PHONE = Pattern.compile(
            "(?:\\+86" + PHONE_GAP + ")?([0-9](?:" + PHONE_GAP + "[0-9]){10,}+)");
    private static final Pattern TRAILING_DIGITS = Pattern.compile("[0-9][0-9" + PHONE_SEPARATORS + "]*+\\z");
    private static final Pattern GROUPING = Pattern.compile("[" + PHONE_SEPARATORS + "]+");
    // 预读跨越 100 码点边界的号码，同时限制关系联查时每行返回的姓名长度。
    private static final int LABEL_WINDOW = 128;
    private static final String NAME = "left(coalesce(nullif(btrim(m.member_name),''),a.display_name)," + LABEL_WINDOW + ")";

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Result<Page> list(Session session, Filter filter, String cursor) {
        View view = authorize(session, "member.read", null);
        var binding = new Binding(view, filter);
        UUID after = cursor == null ? null : cursors.read(cursor, binding);
        var params = parameters(view).addValue("limit", filter.limit() + 1);
        String sql = TREE + "SELECT m.id, " + NAME + " AS label, m.status, a.phone " + PERSONAL;
        if (!view.admin() || filter.nodeId() != null) {
            sql += """
                    AND EXISTS (SELECT FROM iam_member_node r JOIN tree t ON t.id=r.node_id
                        WHERE r.tenant_id=:tenant AND r.membership_id=m.id AND t.visible
                    """ + (filter.nodeId() == null ? ")" : " AND t.id=:node)");
            params.addValue("node", filter.nodeId());
        }
        if (filter.status() != null) {
            sql += " AND m.status=:status";
            params.addValue("status", filter.status());
        }
        if (filter.roleId() != null) {
            // V19 尚无授权。空匹配不能退化为返回全部成员，也不读取旧产品名单。
            if (!jdbc.queryForObject("SELECT to_regclass('iam_member_grant') IS NOT NULL", Boolean.class)) {
                return new Result<>(new Page(List.of(), null), view.policy());
            }
            sql += """
                     AND EXISTS (SELECT FROM iam_member_grant g WHERE g.tenant_id=:tenant
                         AND g.membership_id=m.id AND g.role_id=:role AND g.revoked_at IS NULL)
                    """;
            params.addValue("role", filter.roleId());
        }
        if (after != null) {
            sql += """
                     AND (m.joined_at,m.id) < (SELECT joined_at,id FROM iam_account_tenant
                         WHERE tenant_id=:tenant AND id=:after)
                    """;
            params.addValue("after", after);
        }
        String query = filter.query();
        String needle = query == null ? null : query.toLowerCase(Locale.ROOT);
        // 先按权限和游标取候选，再按实际展示名匹配。提前 LIMIT 会漏掉后面的命中项。
        sql += " ORDER BY m.joined_at DESC,m.id DESC" + (query == null ? " LIMIT :limit" : "");
        List<Member> rows = named.execute(sql, params, statement -> {
            statement.setFetchSize(256);
            var matches = new ArrayList<Member>();
            try (var rs = statement.executeQuery()) {
                while (matches.size() <= filter.limit() && rs.next()) {
                    String name = displayName(rs.getString("label"));
                    String phone = rs.getString("phone");
                    if (needle == null || name.toLowerCase(Locale.ROOT).contains(needle)
                            || query.equals(phone) || (query.length() == 4 && phone != null && phone.endsWith(query))) {
                        matches.add(new Member(rs.getObject("id", UUID.class), name,
                                rs.getString("status"), LogSanitizer.maskPhone(phone)));
                    }
                }
            }
            return matches;
        });
        String next = null;
        if (rows.size() > filter.limit()) {
            rows = rows.subList(0, filter.limit());
            next = cursors.issue(rows.getLast().membershipId(), binding);
        }
        return new Result<>(new Page(rows, next), view.policy());
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Result<Detail> detail(Session session, UUID id) {
        View view = authorize(session, "member.read", null);
        Target target = target(view, id, false);
        // M2-02-G 在接通工作区之前补充按授权裁剪的 grants 投影。
        return new Result<>(new Detail(id, target.name(), target.status(), target.affiliations(),
                List.of(), view.policy()), view.policy());
    }

    // 写入时仅预读账号标识用于排序，锁定状态和任职后再判断目标及实际授权。
    View authorize(Session session, String action, UUID writeTarget) {
        var workspace = session.workspace();
        var actor = workspace.actor();
        UUID tenant = actor.tenantId();
        boolean write = writeTarget != null;
        if (write) {
            jdbc.query("""
                    SELECT account_id FROM iam_account WHERE account_id=? OR account_id=(
                        SELECT account_id FROM iam_account_tenant WHERE tenant_id=? AND id=?)
                    ORDER BY account_id FOR SHARE
                    """, row -> {}, actor.accountId(), tenant, writeTarget);
            jdbc.query("SELECT tenant_id FROM iam_tenant WHERE tenant_id=? FOR SHARE", row -> {}, tenant);
        }
        var versions = jdbc.query("""
                SELECT org_authz_version, org_directory_version, policy_revision
                FROM iam_org_state WHERE tenant_id=?
                """ + (write ? " FOR UPDATE" : ""), rs -> {
            if (!rs.next()) throw missing();
            return new long[]{rs.getLong(1), rs.getLong(2), rs.getLong(3)};
        }, tenant);
        if (write) {
            jdbc.query("""
                    SELECT id FROM iam_account_tenant WHERE tenant_id=? AND id IN (?,?) ORDER BY id FOR UPDATE
                    """, row -> {}, tenant, actor.membershipId(), writeTarget);
        }
        boolean admin = jdbc.query("""
                SELECT a.account_type,m.iam_role FROM iam_account_tenant m
                JOIN iam_account a USING(account_id) JOIN iam_tenant t USING(tenant_id)
                WHERE m.tenant_id=? AND m.id=? AND m.account_id=?
                  AND m.status='ACTIVE' AND a.status='ACTIVE' AND t.status='ACTIVE'
                """, rs -> {
            if (!rs.next()) throw denied();
            if ("TENANT_ADMIN".equals(rs.getString(1)) && "TENANT_ADMIN".equals(rs.getString(2))
                    && session.roleId() == null) return true;
            if ("PERSONAL".equals(rs.getString(1)) && "MEMBER".equals(rs.getString(2)) && session.roleId() != null) return false;
            throw denied();
        }, tenant, actor.membershipId(), actor.accountId());
        Set<UUID> roots = workspace.requireRoots().apply(action);
        if (roots.isEmpty()) throw denied();
        if (admin && !roots.contains(jdbc.queryForObject(
                "SELECT id FROM iam_org_node WHERE tenant_id=? AND kind='HQ'", UUID.class, tenant))) throw denied();
        var scope = new Scope(tenant, actor.accountId(), actor.membershipId(), session.sessionId(), session.roleId(),
                workspace.contextVersion(), session.authzVersion(), roots);
        return new View(scope, admin, versions[2], versions[1], versions[0]);
    }

    Target target(View view, UUID id, boolean assign) {
        if (assign && id.equals(view.scope().membershipId())) throw denied();
        var params = parameters(view).addValue("id", id);
        return named.query(TREE + "SELECT " + NAME + " AS label,m.status,a.status AS account_status,r.relation,"
                + " r.node_id,t.visible FROM iam_account_tenant m JOIN iam_account a USING(account_id) " + """
                LEFT JOIN iam_member_node r ON r.tenant_id=m.tenant_id AND r.membership_id=m.id
                LEFT JOIN tree t ON t.id=r.node_id
                WHERE m.tenant_id=:tenant AND m.id=:id AND a.account_type='PERSONAL' AND m.iam_role='MEMBER' AND m.status<>'REMOVED'
                """, params, rs -> {
            if (!rs.next()) throw missing();
            String label = displayName(rs.getString("label"));
            String status = rs.getString("status");
            boolean active = "ACTIVE".equals(status) && "ACTIVE".equals(rs.getString("account_status"));
            var belong = new HashSet<UUID>();
            var manage = new HashSet<UUID>();
            boolean hidden = false;
            do {
                UUID node = rs.getObject("node_id", UUID.class);
                if (node == null) continue;
                if (!rs.getBoolean("visible")) hidden = true;
                else ("BELONG".equals(rs.getString("relation")) ? belong : manage).add(node);
            } while (rs.next());
            if (!view.admin() && belong.isEmpty() && manage.isEmpty()) throw missing();
            if (assign && (hidden || !active)) throw denied();
            return new Target(label, status, new Affiliations(belong, manage));
        });
    }

    void checkNodes(View view, Affiliations before, Affiliations after) {
        var ids = new HashSet<>(after.belong());
        ids.addAll(after.manage());
        if (ids.isEmpty()) return;
        var params = parameters(view).addValue("ids", new SqlArrayValue("uuid", ids.toArray()));
        named.query(TREE + "SELECT id,active FROM tree WHERE visible AND id=ANY(:ids)", params, rs -> {
            while (rs.next()) {
                UUID node = rs.getObject(1, UUID.class);
                ids.remove(node);
                if (!rs.getBoolean(2) && (after.belong().contains(node) && !before.belong().contains(node)
                        || after.manage().contains(node) && !before.manage().contains(node))) {
                    throw new BusinessException(ErrorCode.INVALID_REQUEST);
                }
            }
            return null;
        });
        if (!ids.isEmpty()) throw missing();
    }

    private MapSqlParameterSource parameters(View view) {
        return new MapSqlParameterSource("tenant", view.scope().tenantId())
                .addValue("roots", new SqlArrayValue("uuid", view.scope().roots().toArray()));
    }

    public static String displayName(String name) {
        // 分组符可任意长。读满窗口时末尾数字可能只是号码前缀，不能原样返回。
        if (name.codePointCount(0, name.length()) == LABEL_WINDOW) {
            name = TRAILING_DIGITS.matcher(name).replaceFirst("***");
        }
        String safe = DISPLAY_PHONE.matcher(name).replaceAll(match -> {
            // 工号与手机号相连时整体处理，不能把后续号码拆在两次匹配之间。
            String digits = GROUPING.matcher(match.group(1)).replaceAll("");
            if (digits.length() == 11) return LogSanitizer.maskPhone(digits);
            return digits.substring(0, 3) + "****" + digits.substring(digits.length() - 4);
        });
        if (safe.codePointCount(0, safe.length()) > 100) {
            safe = safe.substring(0, safe.offsetByCodePoints(0, 100));
        }
        return safe.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85)
                ? "***" : safe;
    }

    private static BusinessException missing() { return new BusinessException(ErrorCode.NOT_FOUND); }
    private static BusinessException denied() { return new BusinessException(ErrorCode.ACCESS_DENIED); }
}
