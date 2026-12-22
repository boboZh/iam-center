package com.iam.admin;

import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.SecurityAudit;
import com.iam.tenant.TenantCodeService;
import com.iam.tenant.TenantService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/admin")
class TenantController {
    private final JdbcTemplate jdbc;
    private final TenantService tenants;
    private final TenantCodeService codes;
    private final SecurityAudit audit;

    TenantController(TenantService tenants, TenantCodeService codes, SecurityAudit audit, JdbcTemplate jdbc) {
        this.tenants = tenants;
        this.codes = codes;
        this.audit = audit;
        this.jdbc = jdbc;
    }

    @GetMapping(value = "/tenant-code-availability", produces = AdminJson.TYPE)
    ResponseEntity<TenantCodeService.Availability> check(@AuthenticationPrincipal AdminAccess.Identity user,
                                         @RequestParam("tenant_code") String code) {
        return AdminJson.ok(audit.execute(user.actor(), null, "TENANT_CODE_CHECK", "iam_tenant", () -> codes.check(code)));
    }

    @PostMapping(value = "/tenants", produces = AdminJson.TYPE)
    ResponseEntity<TenantService.Created> create(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestBody AdminInput input, HttpServletRequest request) {
        JsonNode body = input.body();
        AdminInput.fields(body, "tenant_name", "tenant_code");
        var created = tenants.create(user.actor(), AdminInput.text(body, "tenant_name"), AdminInput.text(body, "tenant_code"));
        UUID tenant = created.tenant().tenantId();
        CreationAudit.record(audit, request, user.actor(), tenant, "TENANT_CREATE", tenant);
        return AdminJson.ok(created);
    }

    @GetMapping(value = "/tenants", produces = AdminJson.TYPE)
    ResponseEntity<AdminPage<TenantService.Tenant>> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword) {
        long offset = AdminPage.offset(page, size, keyword);
        String term = keyword == null ? "" : keyword;
        return AdminJson.ok(audit.execute(user.actor(), null, "TENANT_LIST", "iam_tenant", () -> jdbc.query("""
                WITH matching AS NOT MATERIALIZED (
                    SELECT tenant_id AS entry_id, tenant_code, tenant_name, status FROM iam_tenant
                    WHERE strpos(lower(tenant_code), lower(?)) > 0 OR strpos(lower(tenant_name), lower(?)) > 0
                )
                SELECT counts.total, entries.* FROM (SELECT count(*) AS total FROM matching) counts
                LEFT JOIN (SELECT * FROM matching ORDER BY tenant_code LIMIT ? OFFSET ?) entries ON true
                ORDER BY tenant_code
                """, rows -> {
            return AdminPage.read(rows, page, size, (row, i) -> new TenantService.Tenant(
                        row.getObject("entry_id", UUID.class), row.getString("tenant_code"),
                        row.getString("tenant_name"), row.getString("status")));
        }, term, term, size, offset)));
    }

    @PatchMapping("/tenants/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void rename(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID tenant = AdminInput.id(id);
        audit.execute(user.actor(), tenant, "TENANT_RENAME", id, () -> {
            AdminInput.fields(body, "tenant_name");
            tenants.rename(user.actor(), tenant, AdminInput.text(body, "tenant_name"));
            return null;
        });
    }

    @PutMapping("/tenants/{id}/status")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void status(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        UUID tenant = AdminInput.id(id);
        audit.execute(user.actor(), tenant, "TENANT_STATUS", id, () -> {
            AdminInput.fields(body, "status");
            return tenants.setStatus(user.actor(), tenant, AdminInput.choice(body, "status", TenantService.Status.class));
        });
    }
}
