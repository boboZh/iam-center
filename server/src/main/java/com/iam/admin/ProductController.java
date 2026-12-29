package com.iam.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.product.ProductService;
import com.iam.product.SubscriptionService;
import com.iam.product.WebEntry;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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
class ProductController {
    private final ProductService products;
    private final SubscriptionService subscriptions;
    private final SensitiveOperations sensitive;

    ProductController(ProductService products, SubscriptionService subscriptions, SensitiveOperations sensitive) {
        this.products = products;
        this.subscriptions = subscriptions;
        this.sensitive = sensitive;
    }

    @GetMapping(value = "/products", produces = AdminJson.TYPE)
    ResponseEntity<ProductService.Page> list(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestParam(defaultValue = "1") long page, @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String keyword) {
        return AdminJson.ok(products.list(user.actor(), page, size, keyword));
    }

    @PostMapping(value = "/products", produces = AdminJson.TYPE)
    ResponseEntity<ProductService.Product> create(@AuthenticationPrincipal AdminAccess.Identity user,
            @RequestBody AdminInput input) {
        JsonNode body = input.body();
        AdminInput.fields(body, "product_code", "product_name");
        return AdminJson.ok(products.create(user.actor(),
                AdminInput.text(body, "product_code"), AdminInput.text(body, "product_name")));
    }

    @PatchMapping("/products/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void update(@AuthenticationPrincipal AdminAccess.Identity user, @PathVariable String id, @RequestBody AdminInput input) {
        JsonNode body = input.body();
        AdminInput.fields(body, "product_name", "status", "default_web_client_id", "entry_url");
        WebEntry entry = null;
        if (body.has("default_web_client_id") || body.has("entry_url")) {
            entry = body.path("default_web_client_id").isNull() && body.path("entry_url").isNull()
                    ? new WebEntry(null, null)
                    : new WebEntry(AdminInput.text(body, "default_web_client_id"), AdminInput.text(body, "entry_url"));
        }
        String name = body.has("product_name") ? AdminInput.text(body, "product_name") : null;
        var status = body.has("status") ? AdminInput.choice(body, "status", ProductService.Status.class) : null;
        products.update(user.actor(), AdminInput.id(id), name, status, entry);
    }

    @GetMapping(value = "/tenants/{tenant}/subscriptions", produces = AdminJson.TYPE)
    ResponseEntity<SubscriptionService.Page> listSubscriptions(@AuthenticationPrincipal AdminAccess.Identity user,
            @PathVariable String tenant, @RequestParam(defaultValue = "1") long page,
            @RequestParam(defaultValue = "20") int size) {
        return AdminJson.ok(subscriptions.list(user.actor(), AdminInput.id(tenant), page, size));
    }

    @PutMapping(value = "/tenants/{tenant}/subscriptions/{product}", produces = AdminJson.TYPE)
    ResponseEntity<SubscriptionService.Subscription> subscribe(@AuthenticationPrincipal AdminAccess.Identity user,
            @PathVariable String tenant, @PathVariable String product, @RequestBody AdminInput input) {
        if (SubscriptionService.requestsDisable(input.body())) {
            // 此处拒绝时尚未进入领域审计，沿用管理过滤器的 SUBSCRIPTION_PUT 失败审计。
            sensitive.checkSubscriptionDisable(user.actor());
        }
        var tenantId = AdminInput.id(tenant);
        var saved = subscriptions.put(user.actor(), tenantId, AdminInput.id(product), input.body());
        if (saved.disabledNow()) {
            sensitive.subscriptionDisabled(user.actor(), tenantId);
        }
        return AdminJson.ok(saved.subscription());
    }
}
