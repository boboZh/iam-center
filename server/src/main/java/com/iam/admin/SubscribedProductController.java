package com.iam.admin;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.audit.SecurityAudit;
import com.iam.common.InternalJson;
import com.iam.tenant.ProductAdminService;
import com.iam.tenant.ProductAdminService.Product;
import com.iam.tenant.ProductAdminService.Roster;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@ConditionalOnProperty(name = ProductAdminService.ENABLED, havingValue = "true")
@RequestMapping("/api/admin/tenants/{tenant}/subscribed-products")
class SubscribedProductController {
    record Products(List<Product> items) {}

    private final ProductAdminService admins;
    private final SecurityAudit audit;
    private final ObjectMapper json;

    SubscribedProductController(ProductAdminService admins, SecurityAudit audit, ObjectMapper json) {
        this.admins = admins;
        this.audit = audit;
        this.json = json;
    }

    @GetMapping(produces = AdminJson.TYPE)
    ResponseEntity<Products> list(@AuthenticationPrincipal AdminAccess.Identity user, HttpServletRequest request) {
        requireEmpty(request);
        return ok(audit.execute(user.actor(), user.tenant(), "SUBSCRIBED_PRODUCT_LIST", "iam_tenant_subscription",
                () -> new Products(admins.products(user.tenant()))));
    }

    @GetMapping(value = "/{product}/admins", produces = AdminJson.TYPE)
    ResponseEntity<Roster> get(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String product,
                               HttpServletRequest request) {
        requireEmpty(request);
        UUID id = AdminInput.id(product);
        return ok(audit.execute(user.actor(), user.tenant(), "ADMIN_ROSTER_GET", product,
                () -> admins.get(user.tenant(), id)));
    }

    @PutMapping(value = "/{product}/admins", consumes = AdminJson.TYPE, produces = AdminJson.TYPE)
    ResponseEntity<Roster> replace(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String product,
                                   HttpServletRequest request) {
        if (request.getQueryString() != null || !request.getParameterMap().isEmpty()) throw AdminInput.invalid();
        UUID id = AdminInput.id(product);
        var body = readInput(request).body();
        AdminInput.fields(body, "roster_version", "membership_ids");
        var version = body.path("roster_version");
        var ids = body.path("membership_ids");
        if (!version.isIntegralNumber() || !version.canConvertToLong() || !ids.isArray()) throw AdminInput.invalid();
        var desired = new ArrayList<UUID>();
        for (var value : ids) {
            if (!value.isTextual()) throw AdminInput.invalid();
            desired.add(AdminInput.id(value.textValue()));
        }
        return ok(audit.execute(user.actor(), user.tenant(), "ADMIN_ROSTER_PUT", product,
                () -> admins.replace(user.tenantOperator(), id, version.longValue(), desired)));
    }

    private AdminInput readInput(HttpServletRequest request) {
        try {
            if (!InternalJson.supportsUtf8(MediaType.parseMediaType(request.getContentType()))) {
                throw AdminInput.invalid();
            }
            var input = json.readValue(InternalJson.utf8Body(request.getInputStream()), AdminInput.class);
            if (input == null) throw AdminInput.invalid();
            return input;
        } catch (IOException | IllegalArgumentException malformed) {
            throw AdminInput.invalid();
        }
    }

    private static void requireEmpty(HttpServletRequest request) {
        if (request.getQueryString() != null || !request.getParameterMap().isEmpty()
                || request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null) {
            throw AdminInput.invalid();
        }
    }

    private static <T> ResponseEntity<T> ok(T result) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(result);
    }
}
