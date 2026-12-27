package com.iam.admin;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.client.ClientIds;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

import static org.springframework.http.HttpMethod.DELETE;
import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.HttpMethod.PATCH;
import static org.springframework.http.HttpMethod.POST;
import static org.springframework.http.HttpMethod.PUT;

/** 入口限流与失败审计共用 MVC 匹配器，统一处理上下文路径和路径编码。 */
final class AdminAuditRoute {
    private record Route(MvcRequestMatcher matcher, String action, String resource, String targetVariable) {
        Route(MvcRequestMatcher matcher, String action, String resource) {
            this(matcher, action, resource, null);
        }

        String target(Map<String, String> variables) {
            if (targetVariable == null) {
                return resource;
            }
            String value = variables.get(targetVariable);
            if ("client".equals(targetVariable)) {
                boolean valid = ClientIds.ADMIN_WEB.equals(value) || value != null
                        && value.matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}");
                return valid ? value : resource;
            }
            return canonicalId(value) == null ? resource : value;
        }
    }

    private final List<Route> routes;
    private final MvcRequestMatcher passwordReset;
    private final MvcRequestMatcher memberRemoval;
    private final List<MvcRequestMatcher> invitationWrites;

    AdminAuditRoute(HandlerMappingIntrospector mappings) {
        var mvc = new MvcRequestMatcher.Builder(mappings);
        String accounts = "/api/admin/accounts";
        String tenants = "/api/admin/tenants";
        String members = tenants + "/{tenant}/members";
        String membership = tenants + "/{tenant}/memberships/{id}";
        String subscribed = tenants + "/{tenant}/subscribed-products";
        String admins = subscribed + "/{product}/admins";
        String subscriptions = tenants + "/{tenant}/subscriptions";
        String products = "/api/admin/products";
        String clients = "/api/admin/clients";
        passwordReset = mvc.pattern(POST, accounts + "/{id}/reset-password");
        memberRemoval = mvc.pattern(DELETE, membership);
        String invitations = tenants + "/{tenant}/invitations";
        var create = mvc.pattern(POST, invitations);
        var revoke = mvc.pattern(POST, invitations + "/{id}/revoke");
        var resend = mvc.pattern(POST, invitations + "/{id}/resend");
        invitationWrites = List.of(create, revoke, resend);
        routes = List.of(
                new Route(create, "INVITATION_CREATE", "iam_tenant_invitation"),
                new Route(mvc.pattern(GET, invitations), "INVITATION_LIST", "iam_tenant_invitation"),
                new Route(revoke, "INVITATION_REVOKE", "iam_tenant_invitation", "id"),
                new Route(resend, "INVITATION_RESEND", "iam_tenant_invitation", "id"),
                new Route(mvc.pattern(GET, accounts), "ACCOUNT_LIST", "iam_account"),
                new Route(mvc.pattern(PATCH, accounts + "/{id}"), "ACCOUNT_RENAME", "iam_account", "id"),
                new Route(mvc.pattern(PUT, accounts + "/{id}/status"), "ACCOUNT_STATUS", "iam_account", "id"),
                new Route(passwordReset, "ACCOUNT_RESET_PASSWORD", "iam_account", "id"),
                new Route(mvc.pattern(GET, accounts + "/{id}/identities"), "IDENTITY_LIST", "iam_account", "id"),
                new Route(mvc.pattern(DELETE, accounts + "/{id}/identities/{binding}"),
                        "IDENTITY_UNBIND", "iam_external_identity", "binding"),

                new Route(mvc.pattern(GET, "/api/admin/tenant-code-availability"), "TENANT_CODE_CHECK", "iam_tenant"),
                new Route(mvc.pattern(GET, tenants), "TENANT_LIST", "iam_tenant"),
                new Route(mvc.pattern(POST, tenants), "TENANT_CREATE", "iam_tenant"),
                new Route(mvc.pattern(PATCH, tenants + "/{tenant}"), "TENANT_RENAME", "iam_tenant", "tenant"),
                new Route(mvc.pattern(PUT, tenants + "/{tenant}/status"), "TENANT_STATUS", "iam_tenant", "tenant"),
                new Route(mvc.pattern(GET, members), "MEMBER_LIST", "iam_account_tenant"),
                new Route(mvc.pattern(PATCH, membership), "MEMBER_UPDATE", "iam_account_tenant", "id"),
                new Route(memberRemoval, "MEMBER_REMOVE", "iam_account_tenant", "id"),

                new Route(mvc.pattern(GET, subscribed), "SUBSCRIBED_PRODUCT_LIST", "iam_tenant_subscription"),
                new Route(mvc.pattern(GET, admins), "ADMIN_ROSTER_GET", "iam_product_admin", "product"),
                new Route(mvc.pattern(PUT, admins), "ADMIN_ROSTER_PUT", "iam_product_admin", "product"),
                new Route(mvc.pattern(GET, products), "PRODUCT_LIST", "iam_product"),
                new Route(mvc.pattern(POST, products), "PRODUCT_CREATE", "iam_product"),
                new Route(mvc.pattern(PATCH, products + "/{id}"), "PRODUCT_UPDATE", "iam_product", "id"),
                new Route(mvc.pattern(GET, subscriptions), "SUBSCRIPTION_LIST", "iam_tenant_subscription"),
                new Route(mvc.pattern(PUT, subscriptions + "/{product}"),
                        "SUBSCRIPTION_PUT", "iam_tenant_subscription", "product"),

                new Route(mvc.pattern(GET, clients), "CLIENT_LIST", "iam_client_metadata"),
                new Route(mvc.pattern(POST, clients), "CLIENT_REGISTER", "iam_client_metadata"),
                new Route(mvc.pattern(PUT, clients + "/{client}/configuration"),
                        "CLIENT_CONFIGURE", "iam_client_metadata", "client"),
                new Route(mvc.pattern(POST, clients + "/{client}/rotate-secret"),
                        "CLIENT_ROTATE_SECRET", "iam_client_metadata", "client"),
                new Route(mvc.pattern(POST, "/api/admin/keys/rotate"), "KEY_ROTATE", "iam_jwk_key"),
                new Route(mvc.pattern(GET, "/api/admin/keys"), "KEY_LIST", "iam_jwk_key"),
                new Route(mvc.pattern(GET, "/api/admin/audit-logs"), "AUDIT_LIST", "iam_audit_log"));
    }

    void checkLimits(SensitiveOperations sensitive, HttpServletRequest request, AdminAccess.Identity identity) {
        var reset = passwordReset.matcher(request);
        if (reset.isMatch()) {
            sensitive.checkPasswordReset(identity.actor(), canonicalId(reset.getVariables().get("id")));
        } else if (memberRemoval.matches(request)) {
            sensitive.checkMemberRemoval(identity.tenant(), identity.actor());
        } else if (invitationWrites.stream().anyMatch(route -> route.matches(request))) {
            sensitive.checkInvitation(identity.actor());
        }
    }

    void recordFailure(SecurityAudit audit, HttpServletRequest request, AdminAccess.Identity identity) {
        UUID actor = identity == null ? null : identity.actor();
        UUID tenant = identity == null ? null : identity.tenant();
        for (Route route : routes) {
            var match = route.matcher().matcher(request);
            if (match.isMatch()) {
                var variables = match.getVariables();
                UUID requestedTenant = canonicalId(variables.get("tenant"));
                audit.record(request, actor, requestedTenant == null ? tenant : requestedTenant,
                        route.action(), route.target(variables), false, null);
                return;
            }
        }
        audit.record(request, actor, tenant, "ADMIN_REQUEST", "api/admin", false, null);
    }

    private static UUID canonicalId(String value) {
        if (value == null) {
            return null;
        }
        try {
            UUID id = UUID.fromString(value);
            return id.toString().equals(value) ? id : null;
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }
}
