package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import com.iam.common.SessionDigest;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.AuthorizationChanges;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;

import static com.iam.org.affiliation.GrantScope.IAM;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@org.springframework.test.context.ActiveProfiles("dev")
class WorkspaceLoginIT extends WebAuthFixture {
    @Autowired WorkspaceSessions workspace;
    @Autowired MockSmsGateway gateway;
    @Autowired AuthorizationChanges changes;

    private HttpResponse<String> send(String route, String cookies, String csrf, Object body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/workspace/" + route))
                .header("Origin","https://iam.test").header("Content-Type","application/json");
        if (cookies != null) request.header("Cookie",cookies);
        if (csrf != null) request.header("X-CSRF-Token",csrf);
        return http.send(request.POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body))).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private String value(HttpResponse<String> response, String name) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return response.headers().allValues("Set-Cookie").stream().filter(v -> v.startsWith(name + "="))
                .findFirst().orElseThrow().split(";",2)[0].substring(name.length()+1);
    }

    private MockHttpServletRequest request(String sso, String work) {
        var request = new MockHttpServletRequest();
        request.setCookies(new Cookie(PortalSession.COOKIE,sso),new Cookie(WorkspaceSessions.COOKIE,work));
        return request;
    }

    @Test
    void independentPasswordLoginThenSmsReauthenticationWithoutProduct() throws Exception {
        UUID tenant = tenant("MEMBER",0);
        jdbc.update("DELETE FROM iam_tenant_subscription WHERE tenant_id=?",tenant);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        UUID member = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE tenant_id=?",UUID.class,tenant);
        UUID role = jdbc.queryForObject("""
                INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,'受托人','CUSTOM') RETURNING id
                """,UUID.class,tenant);
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,'TENANT')",
                tenant,role,IAM);
        jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,'role.read')",tenant,role,IAM);
        UUID grant = jdbc.queryForObject("""
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?) RETURNING id
                """,UUID.class,tenant,member,role,IAM);
        jdbc.update("INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)",tenant,member,IAM);
        var start = send("start",null,null,Map.of());
        var pre = value(start,WorkspaceSessions.PRE);
        var credential = Map.of("phone",phone,"password",password);
        String cookie = WorkspaceSessions.PRE+"="+pre;
        assertThat(send("login",cookie,"bad",credential).statusCode()).isEqualTo(403);
        var entered = send("login",cookie,PortalSession.csrf(pre),credential);
        var sso = value(entered,PortalSession.COOKIE);
        var raw = value(entered,WorkspaceSessions.COOKIE);
        var loggedOut = new MockHttpServletRequest();
        loggedOut.setCookies(new Cookie(WorkspaceSessions.COOKIE,raw));
        assertThatThrownBy(() -> workspace.read(loggedOut,false)).hasMessage("SESSION_REVOKED");
        var request = request(sso,raw);
        var initial = workspace.read(request,false);
        assertThat(initial.selected()).isNull();
        workspace.select(request,initial,new WorkspaceSessions.Selection(tenant,member,role,grant,1),
                "1",UUID.randomUUID(),state -> Map.of("context_version",Long.toString(state.context())));
        var active = workspace.read(request,false);
        assertThat(active.context()).isEqualTo(2);
        assertThat(send("login",cookie,PortalSession.csrf(pre),credential).statusCode()).isEqualTo(401);
        String accountCookie = PortalSession.COOKIE + "=" + sso;
        var reused = send("start",accountCookie,null,Map.of());
        var reuse = request(sso,value(reused,WorkspaceSessions.COOKIE));
        assertThat(workspace.read(reuse,false).sequence()).isEqualTo(active.sequence());
        var key = AuthStateKey.authorization(tenant,member,IAM).value();
        changes.execute(tenant, guard -> {
            guard.require(new AuthorizationChanges.Impact(tenant,false, java.util.List.of(new AuthorizationChanges.Target(member,IAM))));
            return true;
        });
        assertThat(redis.opsForValue().get(key)).isEqualTo("2");
        assertThatThrownBy(() -> workspace.read(request,false)).hasMessage("REAUTH_REQUIRED");
        var retry = send("start",accountCookie,null,Map.of("reauthenticate",true));
        String challenge = value(retry,WorkspaceSessions.PRE);
        String cookies = accountCookie + "; " + WorkspaceSessions.PRE + "=" + challenge;
        assertThat(send("sms",cookies,PortalSession.csrf(challenge),Map.of("phone",phone)).statusCode()).isEqualTo(204);
        var response = send("login",cookies,PortalSession.csrf(challenge),
                Map.of("phone",phone,"code",gateway.take(phone,SmsPurpose.LOGIN)));
        var rotated = request(value(response,PortalSession.COOKIE),value(response,WorkspaceSessions.COOKIE));
        assertThat(workspace.read(rotated,false).sequence()).isGreaterThan(active.sequence());
        assertThatThrownBy(() -> workspace.read(request,false)).hasMessage("SESSION_REVOKED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=?",Integer.class,account)).isZero();
    }

    @Test
    void delegateCreatesStoreUnderOwnGuardThenMustReauthenticate() throws Exception {
        UUID tenant = tenant("MEMBER",0);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        UUID hq = jdbc.queryForObject("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','总部') RETURNING id",
                UUID.class,tenant);
        UUID member = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE tenant_id=?",UUID.class,tenant);
        UUID role = jdbc.queryForObject("INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,'建店','CUSTOM') RETURNING id",
                UUID.class,tenant);
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,'TENANT')",tenant,role,IAM);
        jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,'org.create')",tenant,role,IAM);
        UUID grant = jdbc.queryForObject("""
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?) RETURNING id
                """,UUID.class,tenant,member,role,IAM);
        jdbc.update("INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)",tenant,member,IAM);
        // 同一任职同时命中管理域与业务域，应记录一人、两个授权目标。
        jdbc.update("INSERT INTO iam_permission_domain VALUES (?,?,1)", product, product);
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,'TENANT')",
                tenant, role, product);
        jdbc.update("INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?)",
                tenant, member, role, product);
        var pre = value(send("start",null,null,Map.of()),WorkspaceSessions.PRE);
        var entered = send("login",WorkspaceSessions.PRE+"="+pre,PortalSession.csrf(pre),Map.of("phone",phone,"password",password));
        String sso = value(entered,PortalSession.COOKIE);
        String raw = value(entered,WorkspaceSessions.COOKIE);
        var current = request(sso,raw);
        workspace.select(current,workspace.read(current,false),new WorkspaceSessions.Selection(tenant,member,role,grant,1),
                "1",UUID.randomUUID(),state -> Map.of("context_version",Long.toString(state.context())));
        String key = AuthStateKey.authorization(tenant,member,IAM).value();
        redis.opsForValue().set(key,json.writeValueAsString(Map.of("status","BLOCKED","operationId",UUID.randomUUID())));
        assertThatThrownBy(() -> workspace.read(current,false)).hasMessage("AUTH_STATE_UNAVAILABLE");
        redis.delete(key);
        var create = HttpRequest.newBuilder(URI.create("http://localhost:"+port+"/api/v2/tenants/"+tenant+"/nodes"))
                .header("Cookie",PortalSession.COOKIE+"="+sso+"; "+WorkspaceSessions.COOKIE+"="+raw)
                .header("X-Context-Version","2").header("X-CSRF-Token",PortalSession.csrf(raw))
                .header("Idempotency-Key",UUID.randomUUID().toString()).header("Origin","https://iam.test")
                .header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(Map.of("kind","STORE","name","首店",
                        "parent_id",hq,"store_code","A","lifecycle_stage","REGULAR")))).build();
        var result = http.send(create,HttpResponse.BodyHandlers.ofString());
        assertThat(result.statusCode()).as(result.body()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_org_node WHERE tenant_id=? AND kind='STORE'",
                Integer.class,tenant)).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary @> '{"affected_members":1,"affected_domains":2,"affected_stores":1,
                           "requires_relogin":true}'::jsonb
                   AND jsonb_array_length(affected_summary->'affected_targets')=2
                   AND affected_summary->'affected_targets' @> jsonb_build_array(
                       jsonb_build_object('membership_id',?::uuid,'product_id',?::uuid),
                       jsonb_build_object('membership_id',?::uuid,'product_id',?::uuid))
                FROM iam_audit_log WHERE tenant_id=? AND target=? AND action='org.create' AND result='SUCCESS'
                  AND affected_summary->>'request_key'=?
                """, Boolean.class, member, IAM, member, product, tenant, json.readTree(result.body()).get("resource_id").asText(),
                create.headers().firstValue("Idempotency-Key").orElseThrow())).isTrue();
        assertThat(redis.opsForValue().get(AuthStateKey.authorization(tenant, member, product).value())).isEqualTo("2");
        assertThat(redis.opsForValue().get(key)).isEqualTo("2");
        assertThatThrownBy(() -> workspace.read(current,false)).hasMessage("REAUTH_REQUIRED");
    }

    @Test
    void preferredTenantWithNewFloorPromptsLoginWithoutSilentFallback() throws Exception {
        tenant("MEMBER",0);
        UUID preferred = tenant("MEMBER",1);
        insertPreference(product,preferred);
        var sso = portal.create(account,1);
        jdbc.update("INSERT INTO iam_permission_domain VALUES (?,?,1)",product,product);
        jdbc.update("""
                INSERT INTO iam_authz_state(tenant_id,membership_id,product_id,reauth_floor)
                SELECT tenant_id,id,?,nextval('iam_authn_order') FROM iam_account_tenant WHERE tenant_id=?
                """,product,preferred);
        String url = "/oauth2/authorize?" + parameters("business").entrySet().stream()
                .map(e -> e.getKey()+"="+encode(e.getValue())).collect(Collectors.joining("&"));
        var response = get(url,null,sso.cookie());
        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location").orElseThrow()).contains("login").doesNotContain("code=");
        assertThat(jdbc.queryForObject("SELECT revoked_at IS NOT NULL FROM iam_sso_session WHERE session_hash=?",
                Boolean.class, SessionDigest.hash(sso.cookie()))).isTrue();
        assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?",UUID.class,account))
                .isEqualTo(preferred);
    }

    @Test
    void delegateSelectionAndReplayAreSessionBoundAndSelfIsUnavailable() throws Exception {
        var tenant = tenant("MEMBER",0);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        jdbc.update("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','总部')",tenant);
        UUID member = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE tenant_id=?",UUID.class,tenant);
        jdbc.update("INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)",tenant,member,IAM);
        var roles = new java.util.ArrayList<UUID>();
        for (String type : java.util.List.of("SELF","TENANT","TENANT")) {
            var role = jdbc.queryForObject("INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,?,'CUSTOM') RETURNING id",
                    UUID.class,tenant,type+roles.size());
            roles.add(role);
            jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,?::iam_range_kind)",
                    tenant,role,IAM,type);
            for (String code : java.util.List.of("org.read","role.read","member.read"))
                jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,?)",tenant,role,IAM,code);
            jdbc.update("INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?)",
                    tenant,member,role,IAM);
        }
        String pre = value(send("start",null,null,Map.of()),WorkspaceSessions.PRE);
        var entered = send("login",WorkspaceSessions.PRE+"="+pre,PortalSession.csrf(pre),Map.of("phone",phone,"password",password));
        String cookies = PortalSession.COOKIE+"="+value(entered,PortalSession.COOKIE)+"; "+WorkspaceSessions.COOKIE+"="+value(entered,WorkspaceSessions.COOKIE);
        String url = "http://localhost:"+port+"/api/v2/";
        var get = HttpRequest.newBuilder().header("Cookie",cookies).GET();
        var choices = http.send(get.uri(URI.create(url+"workspace/choices")).build(),HttpResponse.BodyHandlers.ofString());
        assertThat(choices.statusCode()).as(choices.body()).isEqualTo(200);
        assertThat(choices.body()).doesNotContain("SELF").contains("TENANT1","TENANT2");
        String token = choices.headers().firstValue("X-CSRF-Token").orElseThrow();
        var select = HttpRequest.newBuilder(URI.create(url+"workspace")).header("Cookie",cookies).header("Origin","https://iam.test")
                .header("X-CSRF-Token",token).header("X-Context-Version","1").header("Content-Type","application/json")
                .header("Idempotency-Key",UUID.randomUUID().toString());
        for (int index : new int[]{0,1,1,2}) {
            var put = select.PUT(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(
                    Map.of("tenant_id",tenant,"role_id",roles.get(index))))).build();
            var result = http.send(put,HttpResponse.BodyHandlers.ofString());
            assertThat(result.statusCode()).as(result.body()).isEqualTo(index==0 ? 403 : index==1 ? 200 : 409);
            if (index==1) assertThat(result.body()).contains("DELEGATE","TENANT1","\"context_version\":\"2\"").doesNotContain("role.create");
        }
        String api = url+"tenants/"+tenant+"/";
        get.setHeader("X-Context-Version","1");
        assertThat(http.send(get.uri(URI.create(api+"members")).build(),HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(409);
        get.setHeader("X-Context-Version","2");
        for (String path : java.util.List.of("nodes","members?role_id="+roles.get(1),"roles","products","roles/"+roles.get(1)+"/holders")) {
            var result = http.send(get.uri(URI.create(api+path)).build(),HttpResponse.BodyHandlers.ofString());
            assertThat(result.statusCode()).as(path+result.body()).isEqualTo(path.endsWith("/holders") ? 403 : 200);
        }
        jdbc.update("UPDATE iam_role_domain SET scope_type='SELF' WHERE role_id=?",roles.get(1));
        var rejected = http.send(get.uri(URI.create(api+"nodes")).build(),HttpResponse.BodyHandlers.ofString());
        assertThat(rejected.statusCode()).isEqualTo(401);
        assertThat(rejected.body()).contains("REAUTH_REQUIRED");
    }
}
