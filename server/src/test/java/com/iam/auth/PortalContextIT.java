package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PortalContextIT extends WebAuthFixture {
    private HttpResponse<String> context(String cookie, String page, String site) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + PortalContextController.PATH))
                .header("X-Portal-Page", page).header("Sec-Fetch-Site", site);
        if (cookie != null) request.header("Cookie", "__Host-iam=" + cookie);
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void anonymousContextCannotExposeAuthorizationOrCreateSso() throws Exception {
        for (String entry : new String[]{"platform", "tenant", "business"}) {
            var start = flows.start(parameters(entry));
            var result = context(start.cookie(), "flow", "same-origin");
            assertThat(result.statusCode()).isEqualTo(200);
            assertThat(result.headers().firstValue("Cache-Control")).contains("no-store");
            assertThat(result.headers().firstValue("Set-Cookie")).isEmpty();
            assertThat(result.headers().firstValue("X-CSRF-Token")).contains(start.csrfToken());
            assertThat(json.readTree(result.body())).isEqualTo(json.valueToTree(
                    Map.of("next", "LOGIN", "entry", entry.toUpperCase(java.util.Locale.ROOT))));
            assertThat(context(start.cookie(), "logout", "same-origin").statusCode()).isEqualTo(401);
            assertThat(context(start.cookie(), "password", "same-origin").statusCode()).isEqualTo(401);
        }
    }

    @Test
    void rejectMissingExpiredAndCrossOriginRequests() throws Exception {
        var start = flows.start(parameters("tenant"));
        assertThat(context(null, "flow", "same-origin").statusCode()).isEqualTo(401);
        var rejected = context(start.cookie(), "flow", "same-site");
        assertThat(rejected.statusCode()).isEqualTo(403);
        assertThat(rejected.headers().firstValue("X-CSRF-Token")).isEmpty();
        assertDeniedAudit(rejected, null, "ACCESS_DENIED");
        assertThat(get(PortalContextController.PATH, "unused", start.cookie()).statusCode()).isEqualTo(403);
        assertThat(get(PortalContextController.PATH, null, start.cookie()).statusCode()).isEqualTo(400);
        assertThat(get(PortalContextController.PATH + "?entry=platform", null, start.cookie()).statusCode()).isEqualTo(400);
        redis.delete("iam:portal:flow:" + com.iam.common.SessionDigest.hash(start.cookie()));
        assertThat(context(start.cookie(), "flow", "same-origin").statusCode()).isEqualTo(401);
    }

    @Test
    void rotationRestoresOnlyTheOriginalEncodedRequestAndRequiresLiveSso() throws Exception {
        tenant("MEMBER", 0);
        var params = parameters("business");
        params.put("state", "a+b&%23=2");
        var start = flows.start(params);
        var login = post("/api/auth/login", start.cookie(), Map.of("identifier", phone, "password", password));
        String session = cookie(login);
        assertThat(context(start.cookie(), "flow", "same-origin").statusCode()).isEqualTo(401);
        var result = context(session, "flow", "same-origin");
        assertThat(result.headers().firstValue("X-CSRF-Token")).contains(PortalSession.csrf(session));
        var path = json.readTree(result.body()).path("authorize").asText();
        assertThat(path).startsWith("/oauth2/authorize?").contains("state=a%2Bb%26%2523%3D2");
        assertThat(get(path, null, session).statusCode()).isEqualTo(302);
        assertThat(context(session, "logout", "same-origin").body()).isEqualTo("{\"next\":\"LOGOUT\"}");
        assertThat(post("/api/auth/logout", session, Map.of()).statusCode()).isEqualTo(204);
        for (String page : new String[]{"flow", "password", "logout"}) {
            assertThat(context(session, page, "same-origin").statusCode()).isEqualTo(401);
        }
    }

    @Test
    void superAdminCannotInitializeApplicationPasswordChange() throws Exception {
        var id = jdbc.queryForObject("SELECT account_id FROM iam_account WHERE platform_role='PLATFORM_SUPER_ADMIN'",
                java.util.UUID.class);
        var response = context(portal.create(id, 1).cookie(), "password", "same-origin");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.headers().firstValue("X-CSRF-Token")).isEmpty();
        assertThat(response.body()).contains("FORBIDDEN_ADMIN_SCOPE").doesNotContain("account_type");
        assertDeniedAudit(response, id, "FORBIDDEN_ADMIN_SCOPE");
    }

    private void assertDeniedAudit(HttpResponse<String> response, java.util.UUID actor, String code) throws Exception {
        assertDeniedAudit(response, actor, null, code);
    }

    private void assertDeniedAudit(HttpResponse<String> response, java.util.UUID actor,
                                   java.util.UUID tenant, String code) throws Exception {
        var requestId = json.readTree(response.body()).get("request_id").asText();
        assertThat(jdbc.queryForMap("""
                SELECT actor_id,tenant_id,action,target,result,summary FROM iam_audit_log WHERE request_id=?
                """, requestId))
                .containsEntry("actor_id", actor).containsEntry("tenant_id", tenant)
                .containsEntry("action", "READ_PORTAL_CONTEXT").containsEntry("target", "iam_account")
                .containsEntry("result", "FAILURE").containsEntry("summary", code);
    }

    @Test
    void tenantDisabledAfterLoginRetainsVerifiedAuditContext() throws Exception {
        var tenant = tenantAdmin();
        String session = cookie(login("tenant", username, password));
        jdbc.update("UPDATE iam_tenant SET status='DISABLED',tenant_version=tenant_version+1 WHERE tenant_id=?", tenant);

        var crossOrigin = context(session, "flow", "same-site");
        assertThat(crossOrigin.statusCode()).isEqualTo(403);
        assertDeniedAudit(crossOrigin, null, "ACCESS_DENIED");

        var rejected = context(session, "flow", "same-origin");
        assertThat(rejected.statusCode()).isEqualTo(403);
        assertDeniedAudit(rejected, account, tenant, "NO_AVAILABLE_TENANT");
    }

    @Test
    void forcedPasswordContextRetainsVerifiedTenantOnRejection() throws Exception {
        var tenant = tenantAdmin();
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        String pending = cookie(login("tenant", username, password));
        jdbc.update("UPDATE iam_tenant SET status='DISABLED',tenant_version=tenant_version+1 WHERE tenant_id=?", tenant);

        var rejected = context(pending, "password", "same-origin");
        assertThat(rejected.statusCode()).isEqualTo(403);
        assertDeniedAudit(rejected, account, tenant, "NO_AVAILABLE_TENANT");
    }

    @Test
    void standalonePasswordPageReportsOnlyOwnPasswordState() throws Exception {
        jdbc.update("UPDATE iam_account SET password_hash=NULL WHERE account_id=?", account);
        var session = portal.create(account, 1);
        var result = context(session.cookie(), "password", "same-origin");
        assertThat(json.readTree(result.body())).isEqualTo(json.valueToTree(
                Map.of("next", "SELF_PASSWORD", "account_type", "PERSONAL", "password_set", false)));
    }

    @Test
    void passwordPageDistinguishesPreSessionFromStandaloneSso() throws Exception {
        var session = portal.create(account, 1);
        assertThat(context(session.cookie(), "password", "same-origin").body())
                .contains("SELF_PASSWORD", "PERSONAL", "\"password_set\":true").doesNotContain("authorize", account.toString());
        tenantAdmin();
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        String pending = cookie(login("tenant", username, password));
        assertThat(context(pending, "password", "same-origin").body())
                .contains("CHANGE_PASSWORD", "TENANT_ADMIN", "/oauth2/authorize?").doesNotContain(account.toString(), "password_set");
        jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", account);
        assertThat(context(pending, "password", "same-origin").statusCode()).isEqualTo(401);
    }
}
