package com.iam.admin;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.SecurityAudit;
import com.iam.tenant.InvitationService;
import com.iam.tenant.MemberService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin/tenants/{tenant}/invitations")
class InvitationController {
    private final InvitationService invitations;
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final SecurityAudit audit;

    InvitationController(InvitationService invitations, JdbcTemplate jdbc, Clock clock, SecurityAudit audit) {
        this.audit = audit;
        this.invitations = invitations;
        this.jdbc = jdbc;
        this.clock = clock;
    }

    private static MemberService.Actor actor(AdminAccess.Identity user) {
        return new MemberService.Actor(user.actor(), user.tenant());
    }

    @PostMapping(produces = AdminJson.TYPE)
    ResponseEntity<InvitationService.Link> create(@AuthenticationPrincipal AdminAccess.Identity user,
            @PathVariable UUID tenant, @RequestBody AdminInput input, HttpServletRequest request) {
        var body = input.body();
        AdminInput.fields(body, "phone", "member_name", "target_product_id", "target_product_ids");
        String name = body.has("member_name") ? AdminInput.text(body, "member_name") : null;
        var link = invitations.create(actor(user), tenant, AdminInput.text(body, "phone"), name, targets(body));
        CreationAudit.record(audit, request, user.actor(), tenant, "INVITATION_CREATE", link.invitation().invitation_id());
        return AdminJson.ok(link);
    }

    private static List<UUID> targets(JsonNode body) {
        // 兼容旧版单选请求，禁止两套字段同时出现。
        if (body.has("target_product_id")) {
            if (body.has("target_product_ids")) throw AdminInput.invalid();
            return List.of(AdminInput.id(AdminInput.text(body, "target_product_id")));
        }
        if (!body.has("target_product_ids")) return List.of();
        var ids = body.get("target_product_ids");
        if (!ids.isArray()) throw AdminInput.invalid();
        var products = new LinkedHashSet<UUID>();
        for (var id : ids) {
            if (!id.isTextual() || !products.add(AdminInput.id(id.textValue()))) throw AdminInput.invalid();
        }
        return List.copyOf(products);
    }

    @PostMapping("/{id}/revoke")
    ResponseEntity<Void> revoke(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable UUID tenant,
                                @PathVariable String id) {
        UUID invitation = AdminInput.id(id);
        audit.execute(user.actor(), tenant, "INVITATION_REVOKE", id, () -> {
            invitations.revoke(actor(user), tenant, invitation);
            return null;
        });
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }

    @PostMapping(value = "/{id}/resend", produces = AdminJson.TYPE)
    ResponseEntity<InvitationService.Link> resend(@AuthenticationPrincipal AdminAccess.Identity user,
            @PathVariable UUID tenant, @PathVariable String id) {
        UUID invitation = AdminInput.id(id);
        return AdminJson.ok(audit.execute(user.actor(), tenant, "INVITATION_RESEND", id,
                () -> invitations.resend(actor(user), tenant, invitation)));
    }

    @GetMapping(produces = AdminJson.TYPE)
    ResponseEntity<AdminPage<InvitationService.Record>> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status) {
        long offset = AdminPage.offset(page, size, null);
        if (status != null) {
            try {
                InvitationService.Status.valueOf(status);
            } catch (IllegalArgumentException invalid) {
                throw AdminInput.invalid();
            }
        }
        return AdminJson.ok(audit.execute(user.actor(), user.tenant(), "INVITATION_LIST", "iam_tenant_invitation",
                () -> jdbc.query("""
                WITH history AS (
                    SELECT invitation_id AS entry_id, invitation_id, tenant_id, phone, member_name,
                        inviter_account_id, created_at, expires_at, accepted_at, revoked_at,
                        CASE WHEN status='PENDING' AND expires_at<=? THEN 'EXPIRED' ELSE status END AS effective_status
                    FROM iam_tenant_invitation WHERE tenant_id=?
                ), matching AS NOT MATERIALIZED (
                    SELECT * FROM history WHERE ?::text IS NULL OR effective_status=?
                )
                SELECT counts.total, entries.*,
                    ARRAY(SELECT product_id FROM iam_invitation_product
                          WHERE invitation_id=entries.invitation_id ORDER BY position) AS target_product_ids
                FROM (SELECT count(*) AS total FROM matching) counts
                LEFT JOIN (SELECT * FROM matching ORDER BY created_at DESC, entry_id LIMIT ? OFFSET ?) entries ON true
                ORDER BY created_at DESC, entry_id
                """, rows -> {
            return AdminPage.read(rows, page, size, InvitationService::read);
        }, Timestamp.from(clock.instant()), user.tenant(), status, status, size, offset)));
    }
}
