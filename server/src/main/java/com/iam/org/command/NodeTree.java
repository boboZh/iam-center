package com.iam.org.command;

import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import static com.iam.org.command.NodeChange.invalid;

@Repository
class NodeTree {
    record Node(UUID id, UUID parent, String kind, String name, String status, long revision, long directory,
                String code, String address, String stage, String planned, String actual) {
        boolean store() { return "STORE".equals(kind); }

        ObjectNode summary() {
            ObjectNode out = JsonNodeFactory.instance.objectNode();
            out.put("id", id.toString()).put("kind", kind).put("name", display(name))
                    .put("status", status).put("revision", revision).put("directory_version", directory);
            if (parent != null) out.put("parent_id", parent.toString());
            if (store()) {
                out.put("store_code", display(code)).put("address", address == null ? null : "[REDACTED]")
                        .put("lifecycle_stage", stage).put("planned_opening_date", planned)
                        .put("actual_opening_date", actual);
            }
            return out;
        }

        // 自由文本仅记录短展示值，避免凭证、验证码或完整手机号进入审计。
        private static String display(String text) {
            if (text == null || text.length() > 32 || !text.matches("[\\p{IsHan}A-Za-z0-9 _-]+")
                    || text.matches("(?i).*(token|bearer|basic|secret|password|验证码|口令|密码).*")
                    || text.replaceAll("\\D", "").length() >= 6) return "[REDACTED]";
            return text;
        }
    }

    // 从自身到总部，统一给鉴权、调区校验和预览使用。
    record Path(Node node, List<UUID> ids, String ancestorStatus) {
        String effective(String own) {
            if ("ARCHIVED".equals(own) || "ACTIVE".equals(ancestorStatus)) return own;
            return ancestorStatus;
        }

        void checkParent(UUID moving) {
            if (!"ACTIVE".equals(effective(node.status())) || node.store() || moving != null && ids.contains(moving)) throw invalid();
        }
    }

    private final JdbcTemplate jdbc;

    NodeTree(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    Path read(UUID tenant, UUID id, Set<UUID> roots) {
        List<Node> chain = jdbc.query("""
                WITH RECURSIVE path AS (
                    SELECT n.*, 0 AS depth FROM iam_org_node n WHERE tenant_id=? AND id=?
                    UNION ALL
                    SELECT n.*, p.depth+1 FROM path p JOIN iam_org_node n
                    ON n.tenant_id=p.tenant_id AND n.id=p.parent_id
                )
                SELECT p.*, s.store_code, s.address, s.lifecycle_stage, s.planned_opening_date, s.actual_opening_date
                FROM path p LEFT JOIN iam_store s ON s.tenant_id=p.tenant_id AND s.store_id=p.id
                ORDER BY p.depth
                """, (rs, i) -> new Node(rs.getObject("id", UUID.class), rs.getObject("parent_id", UUID.class),
                rs.getString("kind"), rs.getString("name"), rs.getString("status"), rs.getLong("revision"),
                rs.getLong("directory_version"), rs.getString("store_code"), rs.getString("address"),
                rs.getString("lifecycle_stage"), rs.getString("planned_opening_date"),
                rs.getString("actual_opening_date")), tenant, id);
        if (chain.stream().noneMatch(n -> roots.contains(n.id()))) throw new BusinessException(ErrorCode.NOT_FOUND);
        Node node = chain.getFirst();
        if (node.store() && node.code() == null) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        String ancestorStatus = "ACTIVE";
        for (Node ancestor : chain.subList(1, chain.size())) {
            if ("ARCHIVED".equals(ancestor.status()) || "ACTIVE".equals(ancestorStatus)) {
                ancestorStatus = ancestor.status();
            }
        }
        return new Path(node, chain.stream().map(Node::id).toList(), ancestorStatus);
    }

    UUID create(UUID tenant, NodeChange change, long directory) {
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_org_node(tenant_id, parent_id, kind, name, directory_version)
                VALUES (?,?,?,?,?) RETURNING id
                """, UUID.class, tenant, change.parent(), change.value("kind"), change.value("name"), directory);
        if ("STORE".equals(change.value("kind"))) {
            jdbc.update("""
                    INSERT INTO iam_store(tenant_id, store_id, store_code, address, lifecycle_stage,
                                          planned_opening_date, actual_opening_date) VALUES (?,?,?,?,?,?,?)
                    """, tenant, id, change.value("store_code"), change.value("address"),
                    change.value("lifecycle_stage"), date(change.value("planned_opening_date")),
                    date(change.value("actual_opening_date")));
        }
        return id;
    }

    void editStore(UUID tenant, Node node, NodeChange change) {
        // 普通快照可见对方尚未提交改码前的旧值，先拒绝互换，避免唯一索引循环等待。
        // 两店同时抢占此前空闲的编码仍由 store_code_ci 仲裁。
        if (change.has("store_code") && jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_store WHERE tenant_id=? AND lower(store_code)=lower(?) AND store_id<>?)
                """, Boolean.class, tenant, change.value("store_code"), node.id())) {
            throw new CommandConflict(CommandConflict.Code.REQUEST_CONFLICT);
        }
        int updated = jdbc.update("""
                UPDATE iam_store SET store_code=?, address=?, lifecycle_stage=?,
                    planned_opening_date=?, actual_opening_date=? WHERE tenant_id=? AND store_id=?
                """, change.merge("store_code", node.code()), change.merge("address", node.address()),
                change.merge("lifecycle_stage", node.stage()), date(change.merge("planned_opening_date", node.planned())),
                date(change.merge("actual_opening_date", node.actual())), tenant, node.id());
        if (updated != 1) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    private static LocalDate date(String value) {
        return value == null ? null : LocalDate.parse(value);
    }
}
