package com.iam.admin;

import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.SecurityAudit;
import com.iam.common.LogSanitizer;
import com.iam.tenant.MemberService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/tenants/{tenant}/members")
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
        return new MemberService.Actor(user.actor(), user.tenant());
    }

    @GetMapping(produces = AdminJson.TYPE)
    ResponseEntity<AdminPage<MemberService.Member>> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword) {
        long offset = AdminPage.offset(page, size, keyword);
        String term = keyword == null ? "" : keyword;
        return AdminJson.ok(audit.execute(user.actor(), user.tenant(), "MEMBER_LIST", "iam_account_tenant", () -> jdbc.query("""
                WITH matching AS NOT MATERIALIZED (
                    SELECT account_id AS entry_id, coalesce(member_name, display_name) AS name, phone,
                           m.status, member_name, iam_role, joined_at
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
                return new MemberService.Member(row.getObject("entry_id", UUID.class), row.getString("name"),
                        phone == null ? null : LogSanitizer.maskPhone(phone), row.getString("status"),
                        row.getString("member_name"), row.getString("iam_role"),
                        row.getTimestamp("joined_at").toInstant().getEpochSecond());
            });
        }, user.tenant(), term, term, term, term, size, offset)));
    }

    record Added(MemberService.Member member, boolean created,
                 @JsonInclude(JsonInclude.Include.NON_NULL) String initial_password) {
        @Override
        public String toString() {
            return "Added[accountId=" + member.accountId() + "]";
        }
    }

    @PostMapping(produces = AdminJson.TYPE)
    ResponseEntity<Added> add(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable UUID tenant,
            @RequestBody AdminInput input, HttpServletRequest request) {
        JsonNode body = input.body();
        AdminInput.fields(body, "phone", "member_name");
        String name = body.has("member_name") ? AdminInput.text(body, "member_name") : null;
        var result = members.add(actor(user), tenant, AdminInput.text(body, "phone"), name);
        CreationAudit.record(audit, request, user.actor(), tenant, "MEMBER_ADD", result.member().accountId());
        return AdminJson.ok(new Added(result.member(), result.created(), result.initialPassword()));
    }

    @PatchMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void patch(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable UUID tenant,
               @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID account = AdminInput.id(id);
        audit.execute(user.actor(), tenant, "MEMBER_UPDATE", id, () -> {
            AdminInput.fields(body, "member_name", "status", "iam_role");
            var patch = new MemberService.Patch(body.has("member_name"),
                    body.hasNonNull("member_name") ? AdminInput.text(body, "member_name") : null,
                    body.has("status") ? AdminInput.choice(body, "status", MemberService.Status.class) : null,
                    body.has("iam_role") ? AdminInput.choice(body, "iam_role", MemberService.Role.class) : null);
            return members.update(actor(user), tenant, account, patch);
        });
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void remove(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable UUID tenant, @PathVariable String id) {
        UUID account = AdminInput.id(id);
        audit.execute(user.actor(), tenant, "MEMBER_REMOVE", id, () -> members.remove(actor(user), tenant, account));
        sensitive.memberRemoved(tenant, account);
    }
}
