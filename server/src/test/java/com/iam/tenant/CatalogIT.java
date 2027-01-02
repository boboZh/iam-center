package com.iam.tenant;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.admin.org.CatalogController;
import com.iam.common.GlobalExceptionHandler;
import com.iam.product.SubscriptionService;
import com.iam.rbac.catalog.BuiltinRoles;
import com.iam.rbac.catalog.CatalogAccess;
import com.iam.rbac.catalog.CatalogAccess.Use;
import com.iam.rbac.catalog.CatalogManifest;
import com.iam.rbac.catalog.CatalogPublisher;
import com.iam.rbac.catalog.CatalogDirectory;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.awaitility.Awaitility.await;
import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class CatalogIT extends ContainerIntegrationTest {
    private static final MemberTls TLS = new MemberTls();
    private static final String BODY = """
            {"version":1,"permissions":[
              {"permission_code":"task.read","name":"查看","module":"任务","clients":["WEB","SERVER"],
               "scope_kind":"STORE","qualification":false,"configurable":true}],
             "templates":[{"template_code":"STAFF","name":"店员","scope_type":"OWN_STORES",
               "permission_codes":["task.read"]}]}
            """;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;
    @Autowired CatalogAccess access;
    @Autowired CatalogDirectory directory;
    @Autowired SubscriptionService subscriptions;
    @LocalServerPort int port;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        TLS.configure(registry);
        registry.add("iam.issuer", () -> "https://iam.test");
        for (int i = 0; i < 2; i++) {
            String prefix = "iam.internal.publishers[" + i + "].";
            String code = i == 0 ? "STORE" : "TEST";
            String cert = i == 0 ? TLS.otherFingerprint : TLS.deniedFingerprint;
            registry.add(prefix + "service-id", () -> "publisher-" + code);
            registry.add(prefix + "product-code", () -> code);
            registry.add(prefix + "certificate-sha256", () -> cert);
            registry.add(prefix + "sources[0]", () -> "127.0.0.1");
        }
    }

    private UUID tenant() {
        UUID tenant = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?, '测试') RETURNING tenant_id
                """, UUID.class, "t" + UUID.randomUUID().toString().substring(0, 8));
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", tenant);
        return tenant;
    }

    private UUID product(String code) {
        return jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES (?,?)
                ON CONFLICT(product_code) DO UPDATE SET product_name=excluded.product_name RETURNING id
                """, UUID.class, code, code);
    }

    private void subscribe(UUID tenant, UUID product, long version, String status) {
        UUID actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false WHERE platform_role='PLATFORM_SUPER_ADMIN'
                RETURNING account_id
                """, UUID.class);
        subscriptions.put(actor, tenant, product, json.createObjectNode().put("status", status)
                .put("starts_at", 0).putNull("expires_at").put("expected_version", version));
    }

    private HttpResponse<String> put(HttpClient client, UUID product, UUID key, String body) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("https://127.0.0.1:" + port
                + "/internal/publisher/v2/products/" + product + "/catalog"))
                .header("Content-Type", "application/json").header("X-Client-Cert", TLS.otherFingerprint);
        if (key != null) request.header("Idempotency-Key", key.toString());
        return client.send(request.PUT(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void publisherIsolationAndStrictValidation() throws Exception {
        UUID id = product("STORE");
        UUID key = UUID.randomUUID();
        for (var client : List.of(TLS.anonymous, TLS.service, TLS.denied)) {
            assertThat(put(client, id, key, BODY).statusCode()).isEqualTo(403);
        }
        assertThat(put(TLS.other, CatalogAccess.MANAGEMENT, key, BODY).statusCode()).isEqualTo(403);
        assertThat(put(TLS.other, id, null, BODY).statusCode()).isEqualTo(400);
        for (var body : List.of(BODY.replace("STORE", "DELEGATED"), BODY.replace("STORE", "TENANT"),
                BODY.replace("WEB", "SERVER"), BODY.replace("店员", "  "), BODY.replace("false", "0"),
                BODY.replace("STAFF", " "), BODY.replace("1,", "1,\"version\":1,"),
                BODY.replace("1,", "1,\"extra\":1,"), BODY.replace("[\"task.read\"]", "[\"no.such\"]"),
                BODY + "{}")) {
            assertThat(put(TLS.other, id, key, body).statusCode()).as(body).isEqualTo(400);
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_command_result WHERE request_key=?", Integer.class, key)).isZero();
    }

    @Test
    void scheduledActivationIsIdempotent(@Autowired BuiltinRoles builtin, @Autowired CatalogPublisher publisher) {
        UUID tenant = tenant();
        UUID store = product("PLANNED");
        publisher.publish("planned", "PLANNED", store, UUID.randomUUID(), UUID.randomUUID(),
                CatalogManifest.parse(new ByteArrayInputStream(BODY.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at)
                VALUES (?,?,now()+interval '1 hour')
                """, tenant, store);
        builtin.activateScheduled();
        String count = "SELECT count(*) FROM iam_access_role WHERE tenant_id=? AND builtin_template_code='STAFF'";
        assertThat(jdbc.queryForObject(count, Integer.class, tenant)).isZero();
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=now() WHERE tenant_id=?", tenant);
        builtin.activateScheduled();
        builtin.activateScheduled();
        assertThat(jdbc.queryForObject(count, Integer.class, tenant)).isOne();
    }

    @Test
    void publicDomainAndVersionBoundPages() throws Exception {
        UUID tenant = tenant();
        UUID account = UUID.randomUUID();
        var mock = MockMvcBuilders.standaloneSetup(new CatalogController((http, t, v, p) ->
                new CatalogDirectory.Scope(tenant, account, account, account, null, "1", 1), directory))
                .setControllerAdvice(new GlobalExceptionHandler()).build();
        String path = "/api/v2/tenants/" + tenant + "/products/" + CatalogAccess.MANAGEMENT;
        String page = mock.perform(get(path + "/permissions").header("X-Context-Version", "1").param("limit", "6"))
                .andExpect(status().isOk()).andExpect(header().string("X-Policy-Revision", "1"))
                .andExpect(jsonPath("$.items.length()").value(6)).andExpect(jsonPath("$.catalog_version").value(1))
                .andReturn().getResponse().getContentAsString();
        String cursor = json.readTree(page).get("next_cursor").asText();
        mock.perform(get(path + "/permissions").header("X-Context-Version", "1")
                        .param("limit", "6").param("cursor", cursor))
                .andExpect(status().isOk()).andExpect(jsonPath("$.items.length()").value(4))
                .andExpect(jsonPath("$.next_cursor").doesNotExist());
        mock.perform(get(path + "/templates").header("X-Context-Version", "1").param("limit", "6").param("cursor", cursor))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("CURSOR_STALE"));
        mock.perform(get(path + "/permissions").header("X-Context-Version", "2"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ROLE_CONTEXT_CHANGED"));
        assertThat(jdbc.queryForList("""
                SELECT permission_code FROM iam_permission WHERE product_id=? AND clients=ARRAY['WEB']
                AND scope_kind='DELEGATED' AND NOT qualification AND configurable
                """, String.class, CatalogAccess.MANAGEMENT)).containsExactlyInAnyOrder("org.read","org.create",
                "org.update","org.move","org.status","member.read","member.assign","role.read","grant.assign","grant.revoke");
    }

    @Test
    void releaseSubscriptionAndRetirement() throws Exception {
        UUID tenant = tenant();
        UUID store = product("STORE");
        UUID other = product("TEST");
        UUID key = UUID.randomUUID();
        subscribe(tenant, store, 0, "ACTIVE");
        Path file = Path.of("../../store-copilot/server/prisma/platform-v2-catalog.json");
        boolean paired = Files.exists(file);
        String first = paired ? Files.readString(file) : BODY;
        var response = put(TLS.other, store, key, first);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(json.readTree(response.body()).path("resource_id").asText()).isEqualTo(store.toString());
        assertThat(put(TLS.denied, other, key, BODY).statusCode()).isEqualTo(200);
        assertThat(put(TLS.denied, other, UUID.randomUUID(), BODY.replace("\"WEB\",\"SERVER\"", "\"SERVER\",\"WEB\""))
                .statusCode()).isEqualTo(200);
        assertThatThrownBy(() -> access.require(tenant, other, Use.READ)).hasMessage("PRODUCT_NOT_SUBSCRIBED");
        subscribe(tenant, other, 0, "ACTIVE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_role_permission WHERE tenant_id=? AND product_id=?",
                Integer.class, tenant, store)).isEqualTo(paired ? 140 : 1);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_access_role WHERE tenant_id=? AND builtin_template_code='STAFF'
                """, Integer.class, tenant)).isEqualTo(2);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_role_domain d JOIN iam_role_template t USING(template_id,product_id)
                WHERE d.tenant_id=? AND d.scope_type=t.scope_type
                """, Integer.class, tenant)).isEqualTo(paired ? 7 : 2);
        var scope = new CatalogDirectory.Scope(tenant, tenant, tenant, tenant, null, "1", 1);
        assertThat(directory.list(() -> scope, store, true, 100, null).body().items()).hasSize(paired ? 6 : 1);
        assertThat(directory.list(() -> scope, store, false, 100, null).body().items()).hasSize(paired ? 60 : 1);
        subscribe(tenant, other, 1, "DISABLED");
        for (var use : List.of(Use.CONFIGURE, Use.ASSIGN, Use.READ)) {
            assertThatThrownBy(() -> access.require(tenant, other, use)).hasMessage("PRODUCT_NOT_SUBSCRIBED");
        }
        for (var use : List.of(Use.REVOKE, Use.DISABLE)) assertThat(access.require(tenant, other, use).catalog()).isOne();
        subscribe(tenant, other, 2, "ACTIVE");
        assertThat(access.require(tenant, other, Use.READ).entitlement()).isEqualTo(3);
        UUID custom = jdbc.queryForObject("""
                INSERT INTO iam_access_role(tenant_id,kind,name) VALUES (?,'CUSTOM','自定义') RETURNING id
                """, UUID.class, tenant);
        jdbc.update("INSERT INTO iam_role_domain VALUES (?,?,?,null,'OWN_STORES')", tenant, custom, other);
        jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,'task.read')", tenant, custom, other);
        String replacement = BODY.replace("task.read", "task.new");
        var keyConflict = put(TLS.denied, other, key, replacement);
        var versionConflict = put(TLS.denied, other, UUID.randomUUID(), replacement);
        assertThat(keyConflict.body()).contains("REQUEST_CONFLICT");
        assertThat(versionConflict.body()).contains("VERSION_CONFLICT");
        assertConflictAudit(keyConflict, "REQUEST_CONFLICT");
        assertConflictAudit(versionConflict, "VERSION_CONFLICT");
        String second = replacement.replace("1,", "2,");
        var a = asyncPut(other, second);
        var b = asyncPut(other, second);
        assertThat(List.of(a.join(), b.join())).containsOnly(200);
        assertThat(put(TLS.denied, other, UUID.randomUUID(), BODY).body()).contains("VERSION_CONFLICT");
        assertThat(put(TLS.denied, other, key, BODY).statusCode()).isEqualTo(200);
        assertThat(put(TLS.denied, other, UUID.randomUUID(), BODY.replace("1,", "3,")).statusCode()).isEqualTo(409);
        assertThat(access.require(tenant, other, Use.READ).catalog()).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_catalog_release WHERE product_id=?", Integer.class, other)).isEqualTo(2);
        assertThat(jdbc.queryForList("""
                SELECT permission_code || ':' || status FROM iam_role_permission JOIN iam_permission USING(product_id,permission_code)
                WHERE tenant_id=? AND product_id=?
                """, String.class, tenant, other)).containsExactly("task.read:RETIRED", "task.read:RETIRED");
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=now()-interval '1 second' WHERE tenant_id=? AND product_id=?",tenant,other);
        assertThatThrownBy(() -> access.require(tenant, other, Use.READ)).hasMessage("PRODUCT_NOT_SUBSCRIBED");
    }

    private void assertConflictAudit(HttpResponse<String> response, String reason) throws Exception {
        assertThat(response.statusCode()).isEqualTo(409);
        var error = json.readTree(response.body());
        assertThat(error.required("code").asText()).isEqualTo(reason);
        String requestId = error.required("request_id").asText();
        await().atMost(Duration.ofSeconds(3)).untilAsserted(() ->
                assertThat(jdbc.queryForList("""
                        SELECT summary FROM iam_audit_log WHERE request_id=? AND action='CATALOG_PUBLISH'
                            AND result='FAILURE'
                        """, String.class, requestId)).containsExactly(reason));
    }

    private CompletableFuture<Integer> asyncPut(UUID product, String body) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return put(TLS.denied, product, UUID.randomUUID(), body).statusCode();
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        });
    }
}
