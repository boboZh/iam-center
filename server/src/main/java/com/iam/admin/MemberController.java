package com.iam.admin;

import java.util.Set;
import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.SecurityAudit;
import com.iam.common.LogSanitizer;
import com.iam.tenant.MemberService;
import org.apache.catalina.Globals;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/tenants/{tenant}")
class MemberController {
    private final MemberService members;
    private final SecurityAudit audit;
    private final JdbcTemplate jdbc;
    private final SensitiveOperations sensitive;

    MemberController(MemberService members, SecurityAudit audit, JdbcTemplate jdbc,
                     SensitiveOperations sensitive) {
        this.members = members;
        this.audit = audit;
        this.jdbc = jdbc;
        this.sensitive = sensitive;
    }

    private static MemberService.Actor actor(AdminAccess.Identity user) {
        return new MemberService.Actor(user.actor(), user.tenant(), user.sid());
    }

    record AdminMembership(UUID account_id, String display_name, String phone_masked, String member_status,
                           String member_name, String iam_role, long joined_at, UUID membership_id,
                           long membership_version, boolean admin_candidate) {}

    private static void checkQuery(HttpServletRequest request, Set<String> allowed) {
        // 先触发解析。Tomcat 可能跳过解码失败的参数，只保留同名的合法值。
        var parameters = request.getParameterMap();
        if (Boolean.TRUE.equals(request.getAttribute(Globals.PARAMETER_PARSE_FAILED_ATTR))) {
            throw AdminInput.invalid();
        }
        parameters.forEach((name, values) -> {
            if (!allowed.contains(name) || values.length != 1 || values[0].isEmpty()) throw AdminInput.invalid();
        });
    }

    private static void requireNoBody(HttpServletRequest request) {
        if (request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null) {
            throw AdminInput.invalid();
        }
    }

    private static long expectedVersion(HttpServletRequest request) {
        checkQuery(request, Set.of("expected_version"));
        String raw = request.getParameter("expected_version");
        if (raw == null || !raw.matches("[1-9][0-9]{0,15}")) throw AdminInput.invalid();
        long version = Long.parseLong(raw);
        if (version > 9_007_199_254_740_991L) throw AdminInput.invalid();
        return version;
    }

    @GetMapping(value = "/members", produces = AdminJson.TYPE)
    ResponseEntity<AdminPage<AdminMembership>> list(@AuthenticationPrincipal AdminAccess.Identity user,
            HttpServletRequest request,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword) {
        requireNoBody(request);
        checkQuery(request, Set.of("page", "size", "keyword"));
        long offset = AdminPage.offset(page, size, keyword);
        String term = keyword == null ? "" : keyword;
        return AdminJson.ok(audit.execute(user.actor(), user.tenant(), "MEMBER_LIST", "iam_account_tenant", () -> jdbc.query("""
                WITH matching AS NOT MATERIALIZED (
                    SELECT m.id AS entry_id, account_id, coalesce(member_name, display_name) AS name, phone,
                           m.status, member_name, iam_role, joined_at, m.membership_version,
                           (a.account_type='PERSONAL' AND a.status='ACTIVE' AND m.status='ACTIVE'
                             AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                                   'iam:account:ver:' || a.account_id, 'iam:tenant:' || m.tenant_id,
                                   'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id))) AS admin_candidate
                    FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                    WHERE m.tenant_id=? AND (strpos(lower(member_name), lower(?)) > 0
                        OR strpos(lower(display_name), lower(?)) > 0 OR phone=? OR right(phone, 4)=?)
                )
                SELECT counts.total, entries.* FROM (SELECT count(*) AS total FROM matching) counts
                LEFT JOIN (SELECT * FROM matching ORDER BY joined_at DESC, entry_id LIMIT ? OFFSET ?) entries ON true
                ORDER BY joined_at DESC, entry_id
                """, rows -> {
            return AdminPage.read(rows, page, size, (row, index) -> {
                String phone = row.getString("phone");
                return new AdminMembership(row.getObject("account_id", UUID.class), row.getString("name"),
                        phone == null ? null : LogSanitizer.maskPhone(phone), row.getString("status"),
                        row.getString("member_name"), row.getString("iam_role"),
                        row.getTimestamp("joined_at").toInstant().getEpochSecond(), row.getObject("entry_id", UUID.class),
                        row.getLong("membership_version"), row.getBoolean("admin_candidate"));
            });
        }, user.tenant(), term, term, term, term, size, offset)));
    }

    @PatchMapping("/memberships/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void patch(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable UUID tenant,
               @PathVariable String id, HttpServletRequest request, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID membership = AdminInput.id(id);
        long expected = expectedVersion(request);
        audit.execute(user.actor(), tenant, "MEMBER_UPDATE", id, () -> {
            AdminInput.fields(body, "member_name", "status");
            var patch = new MemberService.Patch(body.has("member_name"),
                    body.hasNonNull("member_name") ? AdminInput.text(body, "member_name") : null,
                    body.has("status") ? AdminInput.choice(body, "status", MemberService.Status.class) : null);
            return members.update(actor(user), tenant, membership, expected, patch);
        });
    }

    @DeleteMapping("/memberships/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void remove(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable UUID tenant, @PathVariable String id,
                HttpServletRequest request) {
        requireNoBody(request);
        UUID membership = AdminInput.id(id);
        long expected = expectedVersion(request);
        audit.execute(user.actor(), tenant, "MEMBER_REMOVE", id, () -> members.remove(actor(user), tenant, membership, expected));
        sensitive.memberRemoved(tenant, membership);
    }
}
