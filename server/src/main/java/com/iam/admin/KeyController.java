package com.iam.admin;

import com.iam.audit.SecurityAudit;
import com.iam.token.KeyRotationService;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class KeyController {
    private final JdbcTemplate jdbc;
    private final SecurityAudit audit;
    private final KeyRotationService rotations;

    KeyController(JdbcTemplate jdbc, SecurityAudit audit, KeyRotationService rotations) {
        this.rotations = rotations;
        this.jdbc = jdbc;
        this.audit = audit;
    }

    record Key(String kid, String status, long activated_at, Long verify_until) {}

    @PostMapping(value = "/api/admin/keys/rotate", produces = AdminJson.TYPE)
    ResponseEntity<Key> rotate(@AuthenticationPrincipal AdminAccess.Identity user) {
        return AdminJson.ok(audit.execute(user.actor(), null, "KEY_ROTATE", "iam_jwk_key", () -> {
            var key = rotations.rotate(user.platformOperator());
            return new Key(key.kid(), "ACTIVE", key.activatedAt().getEpochSecond(), null);
        }));
    }

    @GetMapping(value = "/api/admin/keys", produces = AdminJson.TYPE)
    ResponseEntity<AdminPage<Key>> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size) {
        long offset = AdminPage.offset(page, size, null);
        return AdminJson.ok(audit.execute(user.actor(), null, "KEY_LIST", "iam_jwk_key", () -> jdbc.query("""
                SELECT counts.total, entries.* FROM (SELECT count(*) AS total FROM iam_jwk_key) counts
                LEFT JOIN (
                    SELECT kid AS entry_id, status, activated_at, verify_until FROM iam_jwk_key
                    ORDER BY activated_at DESC, kid LIMIT ? OFFSET ?
                ) entries ON true ORDER BY activated_at DESC, entry_id
                """, rows -> {
            return AdminPage.read(rows, page, size, (row, index) -> {
                var until = row.getTimestamp("verify_until");
                return new Key(row.getString("entry_id"), row.getString("status"),
                        row.getTimestamp("activated_at").toInstant().getEpochSecond(),
                        until == null ? null : until.toInstant().getEpochSecond());
            });
        }, size, offset)));
    }
}
