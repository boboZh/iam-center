package com.iam.admin;

import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.ErrorCode;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class AuditController {
    private final JdbcTemplate jdbc;
    private final SecurityAudit audit;

    AuditController(JdbcTemplate jdbc, SecurityAudit audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    record Entry(UUID id, String request_id, UUID actor_id, UUID tenant_id, String action,
                 String target, String result, String summary, long created_at) {}

    @GetMapping(value = "/api/admin/audit-logs", produces = AdminJson.TYPE)
    ResponseEntity<AdminPage<Entry>> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(name = "tenant_id", required = false) String tenantId,
            @RequestParam(name = "actor_id", required = false) String actorId,
            @RequestParam(name = "request_id", required = false) String requestId,
            @RequestParam(required = false) String action) {
        long offset = AdminPage.offset(page, size, null);
        UUID tenant = tenantId == null ? null : AdminInput.id(tenantId);
        UUID actor = actorId == null ? null : AdminInput.id(actorId);
        if (invalidFilter(requestId) || invalidFilter(action)) {
            throw AdminInput.invalid();
        }
        // 每次读取也会追加审计，按时间正序让新事件排在已读取的历史记录之后。
        return AdminJson.ok(audit.execute(user.actor(), tenant, "AUDIT_LIST", "iam_audit_log", () -> jdbc.query("""
                WITH matching AS NOT MATERIALIZED (
                    SELECT id AS entry_id, request_id, actor_id, tenant_id, action, target, result, summary, created_at
                    FROM iam_audit_log
                    WHERE (?::uuid IS NULL OR tenant_id=?) AND (?::uuid IS NULL OR actor_id=?)
                      AND (?::text IS NULL OR request_id=?) AND (?::text IS NULL OR action=?)
                )
                SELECT counts.total, entries.* FROM (SELECT count(*) AS total FROM matching) counts
                LEFT JOIN (SELECT * FROM matching ORDER BY created_at, entry_id LIMIT ? OFFSET ?) entries ON true
                ORDER BY created_at, entry_id
                """, rows -> {
            return AdminPage.read(rows, page, size, (row, index) -> new Entry(row.getObject("entry_id", UUID.class),
                    row.getString("request_id"), row.getObject("actor_id", UUID.class), row.getObject("tenant_id", UUID.class),
                    row.getString("action"), row.getString("target"), row.getString("result"),
                    safeSummary(row.getString("summary")), row.getTimestamp("created_at").toInstant().getEpochSecond()));
        }, tenant, tenant, actor, actor, requestId, requestId, action, action, size, offset)));
    }

    private static boolean invalidFilter(String value) {
        return value != null && (value.isEmpty() || value.indexOf(0) >= 0);
    }

    // SecurityAudit 当前只生成业务错误码和恢复操作 ID。未知来源的自由文本不向管理端展示。
    private static String safeSummary(String value) {
        if (value == null || value.matches("operation_id=[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
            return value;
        }
        try {
            return ErrorCode.valueOf(value).name();
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }
}
