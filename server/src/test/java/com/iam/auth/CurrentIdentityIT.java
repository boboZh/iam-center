package com.iam.auth;

import java.net.http.HttpResponse;
import java.sql.Timestamp;
import java.util.List;
import java.util.UUID;

import com.iam.common.LogSanitizer;
import org.junit.jupiter.api.Test;

import static com.iam.support.Memberships.stateKey;
import static org.assertj.core.api.Assertions.assertThat;

class CurrentIdentityIT extends WebAuthFixture {
    private static final String ME = "/api/iam/me";
    private static final String TENANTS = "/api/iam/tenants/";

    @Test
    void auditsDeniedTenantReadsOnceWithVerifiedSession() throws Exception {
        UUID current = tenant("MEMBER", 0);
        String at = businessSession(current).accessToken().getTokenValue();
        String other = TENANTS + UUID.randomUUID();
        assertDeniedAudit(get(other + "/membership", at, null), current, "iam_account_tenant");
        assertDeniedAudit(get(other + "/products", at, null), current, "iam_tenant_subscription");
    }

    @Test
    void auditsDeniedMeWithAuthenticatedPortalIdentity() throws Exception {
        UUID managed = tenantAdmin();
        String pending = cookie(login("tenant", username, password));
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        assertDeniedAudit(get(ME, null, pending), managed, "iam_account");
    }

    private void assertDeniedAudit(HttpResponse<String> response, UUID current, String target) throws Exception {
        assertThat(response.statusCode()).isEqualTo(403);
        var error = json.readTree(response.body());
        assertThat(error.path("code").asText()).isEqualTo("ACCESS_DENIED");
        assertThat(jdbc.queryForMap("""
                SELECT actor_id,tenant_id,action,target,result,summary FROM iam_audit_log WHERE request_id=?
                """, error.get("request_id").asText()))
                .containsEntry("actor_id", account).containsEntry("tenant_id", current)
                .containsEntry("action", "READ_CURRENT_IDENTITY").containsEntry("target", target)
                .containsEntry("result", "FAILURE").containsEntry("summary", "ACCESS_DENIED");
    }

    @Test
    void rejectsNonCanonicalTenantPaths() throws Exception {
        String at = businessSession(tenant("MEMBER", 0)).accessToken().getTokenValue();
        for (String suffix : List.of("/membership", "/products")) {
            for (String id : List.of("ABCDEFAB-1234-4000-8000-123456789ABC", "1-2-3-4-5", "malformed")) {
                var response = get(TENANTS + id + suffix, at, null);
                assertThat(response.statusCode()).as(id + suffix).isEqualTo(400);
                assertThat(json.readTree(response.body()).path("code").asText()).isEqualTo("INVALID_REQUEST");
            }
        }
    }

    @Test
    void reloadsProductCandidatesAndKeepsCurrentSessionTenant() throws Exception {
        UUID first = tenant("MEMBER", 0);
        UUID current = tenant("MEMBER", 1);
        UUID future = tenant("MEMBER", 2);
        UUID unrelated = tenant("MEMBER", 3);
        jdbc.update("DELETE FROM iam_tenant_subscription WHERE tenant_id=?", unrelated);
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=? WHERE tenant_id=?",
                Timestamp.from(clock.instant().plusSeconds(1)), future);
        String at = businessSession(current).accessToken().getTokenValue();
        var response = get(ME, at, null);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        var me = json.readTree(response.body());
        assertThat(me.size()).isEqualTo(5);
        assertThat(me.get("password_set").booleanValue()).isTrue();
        assertThat(response.body()).doesNotContain("password_hash", "{bcrypt}");
        assertThat(me.path("account_id").asText()).isEqualTo(account.toString());
        assertThat(me.path("display_name").asText()).isEqualTo("tester");
        assertThat(me.path("tenant_id").asText()).isEqualTo(current.toString());
        assertThat(me.path("tenants").size()).isEqualTo(2);
        assertThat(me.at("/tenants/0").size()).isEqualTo(2);
        assertThat(me.at("/tenants/0/tenant_id").asText()).isEqualTo(first.toString());
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(clock.instant()), first);
        assertThat(json.readTree(get(ME, at, null).body()).path("tenants").size()).isEqualTo(1);
        assertThat(get(TENANTS + first + "/membership", at, null).statusCode()).isEqualTo(403);
        assertThat(get(TENANTS + unrelated + "/products", at, null).statusCode()).isEqualTo(403);
        jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", account);
        assertThat(get(ME, at, null).statusCode()).isEqualTo(401);
    }

    @Test
    void onlyShowsOwnMembershipAndEffectiveProducts() throws Exception {
        UUID tenant = tenant("MEMBER", 0);
        String at = businessSession(tenant).accessToken().getTokenValue();
        jdbc.update("UPDATE iam_account_tenant SET member_name='local' WHERE tenant_id=?", tenant);
        var member = get(TENANTS + tenant + "/membership", at, null);
        assertThat(member.statusCode()).isEqualTo(200);
        assertThat(member.body()).doesNotContain(phone, "password_set", "password_hash");
        var data = json.readTree(member.body());
        assertThat(data.size()).isEqualTo(7);
        assertThat(data.path("display_name").asText()).isEqualTo("local");
        assertThat(data.path("phone_masked").asText()).isEqualTo(LogSanitizer.maskPhone(phone));
        assertThat(data.path("joined_at").asLong()).isEqualTo(clock.instant().getEpochSecond());
        var products = json.readTree(get(TENANTS + tenant + "/products", at, null).body());
        assertThat(products.size()).isEqualTo(1);
        assertThat(products.at("/0/product_id").asText()).isEqualTo(product.toString());
        assertThat(products.at("/0/status").asText()).isEqualTo("ACTIVE");
        assertThat(get(TENANTS + UUID.randomUUID() + "/membership", at, null).statusCode()).isEqualTo(403);
    }

    @Test
    void platformAndTenantAdminUseSeparateEntryRules() throws Exception {
        UUID managed = tenantAdmin();
        UUID ordinary = subscribedTenant();
        jdbc.update("DELETE FROM iam_tenant_subscription WHERE tenant_id=?", managed);
        String platform = independentPlatformToken();
        var me = json.readTree(get(ME, platform, null).body());
        assertThat(me.path("tenant_id").isNull()).isTrue();
        assertThat(me.path("tenants").isEmpty()).isTrue();
        assertThat(get(TENANTS + managed + "/membership", platform, null).statusCode()).isEqualTo(403);
        String admin = adminToken(managed);
        assertThat(json.readTree(get(ME, admin, null).body()).path("tenants").size()).isEqualTo(1);
        assertThat(get(TENANTS + managed + "/products", admin, null).body()).isEqualTo("[]");
        assertThat(get(TENANTS + ordinary + "/membership", admin, null).statusCode()).isEqualTo(403);
    }

    @Test
    void dedicatedAdminHasNoPhoneAndOnlySeesActiveProducts() throws Exception {
        UUID managed = tenant("TENANT_ADMIN", 0);
        jdbc.update("UPDATE iam_account SET account_type='TENANT_ADMIN',phone=NULL,username=? WHERE account_id=?",
                "dedicated_" + phone, account);
        String at = adminToken(managed);
        var member = json.readTree(get(TENANTS + managed + "/membership", at, null).body());
        assertThat(member.path("phone_masked").isNull()).isTrue();
        assertThat(member.path("member_name").isNull()).isTrue();
        assertThat(member.path("display_name").asText()).isEqualTo("tester");
        String path = TENANTS + managed + "/products";
        assertThat(json.readTree(get(path, at, null).body()).size()).isEqualTo(1);
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(clock.instant()), managed);
        assertThat(get(path, at, null).body()).isEqualTo("[]");
    }

    @Test
    void cookieNeedsAuthenticatedEntryAndLiveSession() throws Exception {
        tenant("MEMBER", 0);
        assertThat(get(ME, null, null).statusCode()).isEqualTo(401);
        assertThat(get(ME, null, flows.start(parameters("business")).cookie()).statusCode()).isEqualTo(401);
        assertThat(get(ME, null, portal.create(account, 1).cookie()).statusCode()).isEqualTo(401);
        String cookie = cookie(login("business", phone, password));
        var result = get(ME, null, cookie);
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(json.readTree(result.body()).get("password_set").booleanValue()).isTrue();
        assertThat(get(ME, "broken", cookie).statusCode()).isEqualTo(401);
        jdbc.update("UPDATE iam_sso_session SET revoked_at=now() WHERE account_id=?", account);
        assertThat(get(ME, null, cookie).statusCode()).isEqualTo(401);
    }

    @Test
    void dedicatedTenantIsSelectedAndForcedChangeCannotRead() throws Exception {
        UUID managed = tenantAdmin();
        String pending = cookie(login("tenant", username, password));
        var me = json.readTree(get(ME, null, pending).body());
        assertThat(me.path("tenant_id").asText()).isEqualTo(managed.toString());
        assertThat(me.path("tenants").size()).isOne();
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
        assertThat(get(ME, null, pending).statusCode()).isEqualTo(403);
        assertThat(get(ME, null, cookie(login("tenant", username, password))).statusCode()).isEqualTo(401);
    }

    @Test
    void pendingCandidateChangeFailsClosed() throws Exception {
        String at = businessSession(tenant("MEMBER", 0)).accessToken().getTokenValue();
        UUID other = tenant("MEMBER", 1);
        String key = stateKey(jdbc, account, other);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, UUID.randomUUID());
        try {
            assertThat(get(ME, at, null).statusCode()).isEqualTo(503);
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        }
    }
}
