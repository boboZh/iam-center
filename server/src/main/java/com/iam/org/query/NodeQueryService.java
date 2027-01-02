package com.iam.org.query;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Supplier;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonUnwrapped;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
public class NodeQueryService {
    // 工作区在查询快照内解析当前 org.read 权限。全租户也须显式给出总部，空集合没有可见节点。
    public record Scope(UUID tenantId, UUID accountId, UUID membershipId, UUID sessionId,
                        UUID roleId, String contextVersion, long authzVersion, Set<UUID> roots) {
        public Scope {
            Objects.requireNonNull(tenantId);
            Objects.requireNonNull(accountId);
            Objects.requireNonNull(membershipId);
            Objects.requireNonNull(sessionId);
            Objects.requireNonNull(contextVersion);
            if (authzVersion < 1) throw new IllegalArgumentException("Invalid authorization version");
            roots = Collections.unmodifiableSortedSet(new TreeSet<>(roots));
        }
    }

    public static final class StaleCursor extends RuntimeException {}

    public record Filter(UUID parentId, String query, String kind, String status, int limit) {}
    record Versions(long authz, long directory, long policy) {}
    public record Result<T>(T body, long policyRevision) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Page(List<Node> items, String nextCursor, long orgAuthzVersion, long orgDirectoryVersion) {}

    public record Ancestor(UUID id, String kind, String name) {}

    @JsonInclude(JsonInclude.Include.ALWAYS)
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Store(String storeCode, String address, String lifecycleStage,
                        String plannedOpeningDate, String actualOpeningDate) {}

    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Node(UUID id, UUID parentId, String kind, String name, String status, String effectiveStatus,
                       long revision, long directoryVersion, List<Ancestor> ancestorPath, @JsonUnwrapped Store store) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final NodeCursor cursors;

    public NodeQueryService(NamedParameterJdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.cursors = new NodeCursor(clock);
    }

    public Result<Page> list(Supplier<Scope> authorize, Filter filter, String cursor) {
        Scope scope = authorize.get();
        Versions versions = versions(scope);
        var binding = new NodeCursor.Binding(scope, filter, versions);
        UUID after = cursor == null ? null : cursors.read(cursor, binding);
        if (filter.parentId() != null) requireNode(scope, filter.parentId());
        List<UUID> ids = pageIds(scope.tenantId(), scope.roots(), filter, after, "HISTORY");
        String next = null;
        if (ids.size() > filter.limit()) {
            ids = ids.subList(0, filter.limit());
            next = cursors.issue(ids.getLast(), binding);
        }
        return page(scope, versions, ids, next);
    }

    public Result<Node> get(Supplier<Scope> authorize, UUID id) {
        Scope scope = authorize.get();
        return new Result<>(requireNode(scope, id), versions(scope).policy());
    }

    public Result<Page> batch(Supplier<Scope> authorize, List<UUID> ids) {
        Scope scope = authorize.get();
        return page(scope, versions(scope), ids, null);
    }

    private Versions versions(Scope scope) {
        return jdbc.query("""
                SELECT org_authz_version, org_directory_version, policy_revision
                FROM iam_org_state WHERE tenant_id = :tenant
                """, Map.of("tenant", scope.tenantId()), rs -> {
            if (!rs.next()) throw new BusinessException(ErrorCode.NOT_FOUND);
            return new Versions(rs.getLong(1), rs.getLong(2), rs.getLong(3));
        });
    }

    private Result<Page> page(Scope scope, Versions versions, List<UUID> ids, String next) {
        Map<UUID, Node> found = details(scope.tenantId(), scope.roots(), ids);
        List<Node> items = ids.stream().map(found::get).filter(Objects::nonNull).toList();
        return new Result<>(new Page(items, next, versions.authz(), versions.directory()), versions.policy());
    }

    private Node requireNode(Scope scope, UUID id) {
        Node node = details(scope.tenantId(), scope.roots(), List.of(id)).get(id);
        if (node == null) throw new BusinessException(ErrorCode.NOT_FOUND);
        return node;
    }

    // 展开只走已核验父节点的直接子级。条件搜索先对授权子树取并集，再过滤、排序、截页。
    public List<UUID> pageIds(UUID tenant, Set<UUID> roots, Filter filter, UUID after, String purpose) {
        if (roots.isEmpty()) return List.of();
        var args = new HashMap<String, Object>();
        args.put("tenant", tenant);
        args.put("roots", roots);
        args.put("size", filter.limit() + 1);
        String prefix = "";
        String condition;
        if (filter.parentId() != null) {
            args.put("parent", filter.parentId());
            condition = "n.parent_id = :parent";
        } else if (filter.query() != null || filter.kind() != null || filter.status() != null) {
            prefix = """
                    WITH RECURSIVE visible(id) AS (
                        SELECT id FROM iam_org_node WHERE tenant_id = :tenant AND id IN (:roots)
                        UNION
                        SELECT c.id FROM visible v JOIN iam_org_node c ON c.parent_id = v.id
                        WHERE c.tenant_id = :tenant
                    )
                    """;
            condition = "n.id IN (SELECT id FROM visible)";
        } else {
            // 重叠授权只显示最上层的根，无须展开整棵树。
            prefix = CHAIN;
            args.put("ids", roots);
            condition = """
                    n.id IN (:roots) AND NOT EXISTS (
                        SELECT FROM chain WHERE target = n.id AND depth > 0 AND id IN (:roots))
                    """;
        }
        if (filter.kind() != null) {
            args.put("kind", filter.kind());
            condition += " AND n.kind = :kind";
        }
        if (filter.status() != null) {
            args.put("status", filter.status());
            condition += " AND n.status = :status";
        }
        if (filter.query() != null) {
            args.put("query", filter.query());
            condition += """
                     AND (strpos(lower(n.name), lower(:query)) > 0 OR EXISTS (
                         SELECT FROM iam_store s WHERE s.tenant_id = n.tenant_id AND s.store_id = n.id
                         AND strpos(lower(s.store_code), lower(:query)) > 0))
                    """;
        }
        // 在 LIMIT 之前计算祖先停用、归档影响。管理目录沿用全状态查询。
        if (!"HISTORY".equals(purpose)) {
            args.put("newOnly", "NEW".equals(purpose));
            condition += """
                     AND NOT EXISTS (
                       WITH RECURSIVE lineage(parent_id,status) AS (
                         SELECT n.parent_id,n.status
                         UNION ALL
                         SELECT a.parent_id,a.status FROM lineage l
                         JOIN iam_org_node a ON a.tenant_id=:tenant AND a.id=l.parent_id
                       ) SELECT FROM lineage WHERE status='ARCHIVED' OR (:newOnly AND status='DISABLED'))
                    """;
        }
        if (after != null) {
            args.put("after", after);
            condition += """
                     AND (n.name, n.id) > (SELECT name, id FROM iam_org_node
                                             WHERE tenant_id = :tenant AND id = :after)
                    """;
        }
        return jdbc.queryForList(prefix + "SELECT n.id FROM iam_org_node n WHERE n.tenant_id = :tenant AND "
                + condition + " ORDER BY n.name, n.id LIMIT :size", args, UUID.class);
    }

    private static final String CHAIN = """
            WITH RECURSIVE chain AS (
                SELECT id AS target, id, parent_id, kind, name, status, 0 AS depth
                FROM iam_org_node WHERE tenant_id = :tenant AND id IN (:ids)
                UNION ALL
                SELECT c.target, p.id, p.parent_id, p.kind, p.name, p.status, c.depth + 1
                FROM chain c JOIN iam_org_node p ON p.id = c.parent_id WHERE p.tenant_id = :tenant
            )
            """;

    public Map<UUID, Node> details(UUID tenant, Set<UUID> roots, List<UUID> ids) {
        if (ids.isEmpty() || roots.isEmpty()) return Map.of();
        return jdbc.query(CHAIN + """
                SELECT c.*, n.revision, n.directory_version, s.store_code, s.address,
                       s.lifecycle_stage, s.planned_opening_date, s.actual_opening_date
                FROM chain c JOIN iam_org_node n ON n.tenant_id = :tenant AND n.id = c.target
                LEFT JOIN iam_store s ON s.tenant_id = n.tenant_id AND s.store_id = n.id
                ORDER BY c.target, c.depth DESC
                """, Map.of("tenant", tenant, "ids", ids), rs -> { return readNodes(rs, roots); });
    }

    // 每个目标从总部读到自身。不可见祖先仅影响有效状态，不进入回显路径。
    private static Map<UUID, Node> readNodes(ResultSet rs, Set<UUID> roots) throws SQLException {
        var nodes = new HashMap<UUID, Node>();
        while (rs.next()) {
            var path = new ArrayList<Ancestor>();
            boolean visible = false;
            String effective = "ACTIVE";
            do {
                UUID id = rs.getObject("id", UUID.class);
                visible |= roots.contains(id);
                String status = rs.getString("status");
                if ("ARCHIVED".equals(status) || "ACTIVE".equals(effective)) effective = status;
                String kind = rs.getString("kind");
                String name = rs.getString("name");
                if (rs.getInt("depth") == 0) {
                    if (visible) {
                        nodes.put(id, new Node(id, rs.getObject("parent_id", UUID.class), kind, name, status,
                                effective, rs.getLong("revision"), rs.getLong("directory_version"), path,
                                "STORE".equals(kind) ? readStore(rs) : null));
                    }
                    break;
                }
                if (visible) {
                    if (path.size() == 32) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                    path.add(new Ancestor(id, kind, name));
                }
            } while (rs.next());
        }
        return nodes;
    }

    private static Store readStore(ResultSet rs) throws SQLException {
        String code = rs.getString("store_code");
        if (code == null) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        return new Store(code, rs.getString("address"), rs.getString("lifecycle_stage"),
                Objects.toString(rs.getObject("planned_opening_date", java.time.LocalDate.class), null),
                Objects.toString(rs.getObject("actual_opening_date", java.time.LocalDate.class), null));
    }
}
