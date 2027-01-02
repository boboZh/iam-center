package com.iam.tenant;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static com.iam.support.Memberships.stateKey;
import static org.assertj.core.api.Assertions.*;

class InternalMembersIT extends ContainerIntegrationTest {
    static final MemberTls tls = new MemberTls();
    static final String COUNTER = "iam:limit:members:form-api:MEMBER_SEARCH";
    static final String ACTIVE_COUNTER = "iam:limit:members:form-api:MEMBER_ACTIVE_BATCH";
    @LocalServerPort int port;
    @Autowired MemberReadAccess access;
    @Autowired org.springframework.transaction.support.TransactionTemplate tx;
    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired ObjectMapper json;
    UUID tenant;

    @DynamicPropertySource
    static void internal(DynamicPropertyRegistry registry) {
        tls.configure(registry);
        registry.add("iam.legacy.product-admin-enabled", () -> true);
        registry.add("iam.issuer", () -> "https://iam.test");
        registry.add("iam.internal.verify.per-minute.form-api", () -> 37);
        registry.add("iam.internal.verify.per-minute.other-api", () -> 11);
        registry.add("iam.internal.services[1].service-id", () -> "other-api");
        registry.add("iam.internal.services[1].product-code", () -> "OTHER");
        registry.add("iam.internal.services[1].certificate-sha256", () -> tls.otherFingerprint);
        registry.add("iam.internal.services[1].sources[0]", () -> "127.0.0.1");
        registry.add("iam.internal.services[2].service-id", () -> "form-api");
        registry.add("iam.internal.services[2].product-code", () -> "FORM");
        registry.add("iam.internal.services[2].certificate-sha256", () -> tls.deniedFingerprint);
        registry.add("iam.internal.services[2].sources[0]", () -> "192.0.2.1");
    }

    @BeforeEach
    void subscribe() {
        redis.delete("iam:limit:verify:form-api");
        redis.delete("iam:limit:verify:other-api");
        redis.delete(COUNTER);
        redis.delete(ACTIVE_COUNTER);
        tenant = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?, 'Test') RETURNING tenant_id
                """, UUID.class, "t" + UUID.randomUUID().toString().substring(0, 8));
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','Form') ON CONFLICT DO NOTHING");
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at)
                SELECT ?,id,now() FROM iam_product WHERE product_code='FORM'
                """, tenant);
    }

    private HttpResponse<String> get(HttpClient client, String id, String query) throws Exception {
        var url = URI.create("https://127.0.0.1:" + port + "/internal/iam/tenants/" + id + "/members" + query);
        return client.send(HttpRequest.newBuilder(url).header("Authorization", "Bearer fake")
                .header("X-Product-Code", "OTHER").header("X-Client-Cert", tls.fingerprint).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void onlyCurrentAcceptedTargetCanSupplyBasicAccess() throws Exception {
        UUID person = add(tenant, "13670993000", "Employee", null, "ACTIVE");
        String path = "/" + person + "/invitation-grant";
        assertThat(get(tls.anonymous, tenant.toString(), path).statusCode()).isEqualTo(401);
        assertThat(get(tls.service, tenant.toString(), path + "?product_code=FORM").statusCode()).isEqualTo(400);
        assertThat(get(tls.service, tenant.toString(), path).body()).isEqualTo("{\"invitation_id\":null}");
        // 无定向邀请的已有成员也能通过通讯录分配本地权限。
        assertThat(get(tls.service, tenant.toString(), "?keyword=Employee").body()).contains(person.toString());
        UUID invitation = jdbc.queryForObject("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,inviter_account_id,token_hash,
                    status,accepted_account_id,accepted_at)
                VALUES (?,'13670993000',?,repeat('a',64),'ACCEPTED',?,now()) RETURNING invitation_id
                """, UUID.class, tenant, person, person);
        jdbc.update("INSERT INTO iam_product(product_code, product_name) VALUES ('OTHERINV','Other')");
        jdbc.update("""
                INSERT INTO iam_invitation_product SELECT ?,id,CASE WHEN product_code='FORM' THEN 2 ELSE 1 END
                FROM iam_product WHERE product_code IN ('FORM','OTHERINV')
                """, invitation);
        jdbc.update("UPDATE iam_account_tenant SET join_invitation_id=? WHERE account_id=?", invitation, person);
        var currentGrant = grant(tls.service, relation(person));
        assertThat(json.readTree(currentGrant.body()).required("invitation_id").asText()).isEqualTo(invitation.toString());
        // 隔离测试库模拟产品自己的档案与已处理事件，两个表不属于 IAM 迁移。
        jdbc.execute("CREATE TABLE test_applied_invitation(id uuid PRIMARY KEY)");
        jdbc.execute("""
                CREATE TABLE test_product_profile(tenant_id uuid,account_id uuid,basic_access boolean,
                    PRIMARY KEY(tenant_id,account_id))
                """);
        for (int attempt=0; attempt<3; attempt++) {
            var response = get(tls.service, tenant.toString(), path);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
            var result = json.readTree(response.body());
            assertThat(result.size()).isOne();
            UUID event = UUID.fromString(result.get("invitation_id").asText());
            assertThat(event).isEqualTo(invitation);
            boolean fail = attempt == 0;
            tx.executeWithoutResult(status -> {
                if (jdbc.update("INSERT INTO test_applied_invitation VALUES (?) ON CONFLICT DO NOTHING", event) == 1) {
                    jdbc.update("""
                            INSERT INTO test_product_profile VALUES (?,?,true)
                            ON CONFLICT (tenant_id,account_id) DO UPDATE SET basic_access=true
                            """, tenant, person);
                }
                if (fail) status.setRollbackOnly();
            });
            if (fail) {
                assertThat(jdbc.queryForList("SELECT * FROM test_product_profile")).isEmpty();
            } else {
                // 首次成功后产品管理员撤权，再次收到同一邀请不能重新开通。
                assertThat(jdbc.queryForList("SELECT basic_access FROM test_product_profile", Boolean.class))
                        .containsExactly(attempt == 1);
                jdbc.update("UPDATE test_product_profile SET basic_access=false");
            }
        }
        assertThat(jdbc.queryForList("""
                SELECT target FROM iam_audit_log WHERE action='INVITATION_GRANT' AND tenant_id=? AND result='SUCCESS'
                """, String.class, tenant)).containsOnly("FORM");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE account_id=?", person);
        assertThat(json.readTree(get(tls.service, tenant.toString(), path).body()).get("invitation_id").isNull()).isTrue();
        jdbc.update("UPDATE iam_account_tenant SET status='ACTIVE' WHERE account_id=?", person);
        jdbc.update("""
                DELETE FROM iam_invitation_product WHERE invitation_id=? AND position=2
                """, invitation);
        assertThat(json.readTree(get(tls.service, tenant.toString(), path).body()).get("invitation_id").isNull()).isTrue();
        jdbc.update("DELETE FROM iam_invitation_product WHERE invitation_id=?", invitation);
        assertThat(json.readTree(get(tls.service, tenant.toString(), path).body()).get("invitation_id").isNull()).isTrue();
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", tenant);
        assertThat(get(tls.service, tenant.toString(), path).statusCode()).isEqualTo(403);
    }

    @Test
    void rejectsRequestsIfRedisCannotCount() throws Exception {
        redis.opsForValue().set(COUNTER, "not-an-integer");
        var unavailable = get(tls.service, tenant.toString(), "");
        assertThat(unavailable.statusCode()).isEqualTo(503);
        assertThat(json.readTree(unavailable.body()).get("code").asText()).isEqualTo("AUTH_STATE_UNAVAILABLE");
    }

    @Test
    void missingCertificateAndLimitedServiceAreAudited() throws Exception {
        var denied = get(tls.anonymous, tenant.toString(), "");
        assertThat(denied.statusCode()).isEqualTo(401);
        assertThat(json.readTree(denied.body()).get("code").asText()).isEqualTo("INVALID_CREDENTIALS");
        assertThat(redis.hasKey(COUNTER)).isFalse();
        var invalid = get(tls.service, "1-1-1-1-1", "");
        assertThat(invalid.statusCode()).isEqualTo(400);
        assertThat(get(tls.service, "ABCDEF01-1111-1111-1111-111111111111", "").statusCode()).isEqualTo(400);
        assertThat(redis.getExpire(COUNTER)).isBetween(1L, 60L);
        redis.opsForValue().set(COUNTER, "120", java.time.Duration.ofSeconds(40));
        var limited = get(tls.service, tenant.toString(), "?keyword=13800001234");
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValueAsLong("Retry-After").orElseThrow()).isBetween(1L, 40L);
        var id = json.readTree(limited.body()).get("request_id").asText();
        assertThat(jdbc.queryForMap("SELECT * FROM iam_audit_log WHERE request_id=?", id))
                .containsEntry("service_id", "form-api").containsEntry("tenant_id", tenant)
                .containsEntry("target", "FORM").containsEntry("result", "FAILURE")
                .containsEntry("summary", "RATE_LIMITED").doesNotContainValue("13800001234");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE service_id IS NULL AND tenant_id=?
                AND summary='INVALID_CREDENTIALS'
                """, Integer.class, tenant)).isOne();
    }

    @Test
    void requiresActiveSubscriptionAndNoGuardInReadSnapshot() {
        var scope = new MemberReadAccess.Scope(tenant, "FORM");
        assertThat(access.read(scope, () -> jdbc.queryForObject("SHOW transaction_isolation", String.class)))
                .isEqualTo("repeatable read");
        rejected(new MemberReadAccess.Scope(tenant, "OTHER"));
        rejected(new MemberReadAccess.Scope(UUID.randomUUID(), "FORM"));
        for (String key : new String[]{"iam:tenant:" + tenant, "iam:entitlement:" + tenant + ":FORM"}) {
            jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, UUID.randomUUID());
            rejected(scope);
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        }
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE product_code='FORM'");
        try {
            rejected(scope);
        } finally {
            jdbc.update("UPDATE iam_product SET status='ACTIVE' WHERE product_code='FORM'");
        }
        jdbc.update("UPDATE iam_tenant SET status='DISABLED' WHERE tenant_id=?", tenant);
        rejected(scope);
        jdbc.update("UPDATE iam_tenant SET status='ACTIVE' WHERE tenant_id=?", tenant);
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=now()+interval '1 day' WHERE tenant_id=?", tenant);
        rejected(scope);
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=now()-interval '1 day',expires_at=now() WHERE tenant_id=?", tenant);
        rejected(scope);
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=null,status='DISABLED' WHERE tenant_id=?", tenant);
        rejected(scope);
    }

    private void rejected(MemberReadAccess.Scope scope) {
        assertThatThrownBy(() -> access.read(scope, () -> fail("unexpected member query")))
                .isInstanceOf(BusinessException.class).hasMessage("PRODUCT_NOT_SUBSCRIBED");
    }

    private UUID add(UUID tenantId, String phone, String display, String name, String status) {
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,username,display_name,password_hash,account_type)
                VALUES (?,?,?,?,?) RETURNING account_id
                """, UUID.class, phone, phone == null ? UUID.randomUUID().toString() : null, display, "test",
                phone == null ? "TENANT_ADMIN" : "PERSONAL");
        jdbc.update("""
                INSERT INTO iam_account_tenant(tenant_id,account_id,member_name,status,removed_at,iam_role)
                VALUES (?,?,?,?,CASE WHEN ?='REMOVED' THEN now() END,?)
                """, tenantId, account, name, status, status, phone == null ? "TENANT_ADMIN" : "MEMBER");
        return account;
    }

    private JsonNode search(String query) throws Exception {
        var response = get(tls.service, tenant.toString(), query);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control").orElseThrow()).contains("no-store");
        assertThat(response.body()).doesNotContain("13812349876", "password", "iam_role");
        return json.readTree(response.body());
    }

    @Test
    void batchPicksCurrentOrLatestHistoryOnceAndIgnoresPreviousGuard() throws Exception {
        UUID account = add(tenant, "13812349861", "Personal", "Old", "REMOVED");
        String oldKey = stateKey(jdbc, account, tenant);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", oldKey, UUID.randomUUID());
        jdbc.update("UPDATE iam_account_tenant SET removed_at=now()-interval '1 day' WHERE account_id=?", account);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,member_name) VALUES (?,?,'New')", account, tenant);
        String body = json.writeValueAsString(Map.of("account_ids", List.of(account)));
        var active = postMembers(tls.service, "active-batch", body);
        assertThat(active.statusCode()).isEqualTo(200);
        assertThat(json.readTree(active.body()).at("/items/0/display_name").asText()).isEqualTo("New");
        for (String status : List.of("ACTIVE", "DISABLED", "REMOVED")) {
            jdbc.update("""
                    UPDATE iam_account_tenant SET status=?,removed_at=CASE WHEN ?='REMOVED' THEN now() END
                    WHERE account_id=? AND member_name='New'
                    """, status, status, account);
            var members = json.readTree(batch(tls.service, body).body());
            assertThat(members.size()).isOne();
            assertThat(members.get(0).get("display_name").asText()).isEqualTo("New");
            assertThat(members.get(0).get("member_status").asText()).isEqualTo(status);
        }
    }

    @Test
    void historicalStatusDoesNotEstablishCurrentEligibility() throws Exception {
        UUID id = add(tenant, "13812349869", "Former", null, "ACTIVE");
        String query = "?keyword=9869";
        assertThat(search(query).at("/items/0/account_id").asText()).isEqualTo(id.toString());
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", id);
        assertThat(search(query).get("total").asInt()).isZero();
        var response = batch(tls.service, json.writeValueAsString(Map.of("account_ids", List.of(id))));
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(json.readTree(response.body()).get(0)).isEqualTo(json.readTree("""
                {"account_id":"%s","display_name":"Former","phone_masked":"138****9869","member_status":"ACTIVE"}
                """.formatted(id)));
        var grant = get(tls.service, tenant.toString(), "/" + id + "/invitation-grant");
        assertThat(grant.statusCode()).isEqualTo(200);
        assertThat(grant.body()).isEqualTo("{\"invitation_id\":null}");
    }

    @Test
    void searchUsesOnlyActiveAccountsInPathTenantAndReturnsMinimalFields() throws Exception {
        var id = add(tenant, "13812349876", "Alice", "Shop A", "ACTIVE");
        add(tenant, null, "Admin", null, "ACTIVE");
        add(tenant, "13811112222", "Bob", null, "ACTIVE");
        add(tenant, "13812349877", "Disabled", null, "DISABLED");
        add(tenant, "13812349878", "Removed", null, "REMOVED");
        var disabled = add(tenant, "13812349879", "Global", null, "ACTIVE");
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", disabled);
        UUID other = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('other','Other') RETURNING tenant_id
                """, UUID.class);
        add(other, "13812349880", "Other", null, "ACTIVE");
        var page = search("");
        assertThat(page.size()).isEqualTo(4);
        assertThat(page.get("page").asInt()).isOne();
        assertThat(page.get("size").asInt()).isEqualTo(20);
        assertThat(page.get("total").asInt()).isEqualTo(2);
        assertThat(page.get("items").size()).isEqualTo(2);
        assertThat(search("?keyword=admin").get("total").asInt()).isZero();
        for (String term : new String[]{"alice", "shoP", "13812349876", "%2B86%2013812349876", "9876"}) {
            var matches = search("?keyword=" + term);
            assertThat(matches.get("total").asInt()).isOne();
            assertThat(matches.at("/items/0")).isEqualTo(json.readTree("""
                    {"account_id":"%s","display_name":"Shop A","phone_masked":"138****9876",
                     "member_status":"ACTIVE","membership_id":"%s"}
                    """.formatted(id, relation(id))));
        }
        for (String term : new String[]{"1234", "13899999876", "%25", "_"}) {
            assertThat(search("?keyword=" + term).get("total").asInt()).isZero();
        }
        assertThat(search("?page=1&size=1").at("/items/0")).isNotEqualTo(search("?page=2&size=1").at("/items/0"));
        var empty = search("?page=9007199254740991&size=100");
        assertThat(empty.get("total").asInt()).isEqualTo(2);
        assertThat(empty.get("items").size()).isZero();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE tenant_id=? AND result='SUCCESS'
                AND service_id='form-api' AND action='MEMBER_SEARCH' AND summary IS NULL
                """, Integer.class, tenant)).isPositive();
    }

    @Test
    void rejectsPhoneProbesAndInvalidPaginationAndChecksHttpSubscription() throws Exception {
        for (String query : new String[]{"keyword=13", "keyword=138", "keyword=12345", "keyword=1234567890",
                "keyword=", "keyword=%20", "keyword=a&keyword=b", "page=0", "page=9007199254740992", "page=",
                "size=0", "size=101", "size=1.5", "size=10&size=20"}) {
            var response = get(tls.service, tenant.toString(), "?" + query);
            assertThat(response.statusCode()).as(query).isEqualTo(400);
            assertThat(json.readTree(response.body()).get("code").asText()).isEqualTo("INVALID_REQUEST");
        }
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", tenant);
        var response = get(tls.service, tenant.toString(), "?product_code=OTHER");
        assertThat(response.statusCode()).isEqualTo(403);
        var body = json.readTree(response.body());
        assertThat(body.get("code").asText()).isEqualTo("PRODUCT_NOT_SUBSCRIBED");
        assertThat(jdbc.queryForObject("SELECT summary FROM iam_audit_log WHERE request_id=?", String.class,
                body.get("request_id").asText())).isEqualTo("PRODUCT_NOT_SUBSCRIBED");
    }

    private HttpResponse<String> batch(HttpClient client, String body) throws Exception {
        return postMembers(client, "batch", body);
    }

    private HttpResponse<String> postMembers(HttpClient client, String operation, String body) throws Exception {
        var url = URI.create("https://127.0.0.1:" + port + "/internal/iam/tenants/" + tenant + "/members/" + operation);
        return client.send(HttpRequest.newBuilder(url).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void activeBatchChecksExactPersonalAccountsInThisTenantWithoutRequiringAnInvitation() throws Exception {
        UUID other = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('elsewhere','Other') RETURNING tenant_id
                """, UUID.class);
        UUID active = add(tenant, "13670993101", "Global", "本企业姓名", "ACTIVE");
        UUID globalDisabled = add(tenant, "13670993102", "Disabled", null, "ACTIVE");
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", globalDisabled);
        UUID removed = add(tenant, "13670993103", "Former", null, "REMOVED");
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", removed, other);
        UUID disabled = add(tenant, "13670993104", "Disabled", null, "DISABLED");
        UUID foreign = add(other, "13670993105", "Foreign", null, "ACTIVE");
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                "iam:account:ver:" + foreign, UUID.randomUUID());
        UUID admin = add(tenant, null, "Dedicated", null, "ACTIVE");
        add(tenant, "13670993106", "Unrequested", null, "ACTIVE");
        String body = json.writeValueAsString(Map.of("account_ids",
                List.of(removed, foreign, active, disabled, globalDisabled, admin, UUID.randomUUID())));
        var response = postMembers(tls.service, "active-batch", body);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(json.readTree(response.body())).isEqualTo(json.readTree("""
                {"items":[{"account_id":"%s","display_name":"本企业姓名"}]}
                """.formatted(active)));
        assertThat(jdbc.queryForMap("""
                SELECT service_id,target,result FROM iam_audit_log WHERE tenant_id=? AND action='MEMBER_ACTIVE_BATCH'
                """, tenant)).containsEntry("service_id", "form-api").containsEntry("result", "SUCCESS")
                .containsEntry("target", "FORM");
        String historical = json.writeValueAsString(Map.of("account_ids", List.of(globalDisabled)));
        assertThat(json.readTree(batch(tls.service, historical).body()).get(0).get("member_status").asText())
                .isEqualTo("ACTIVE");
        assertThat(postMembers(tls.service, "active-batch", historical).body()).isEqualTo("{\"items\":[]}");
        assertThat(postMembers(tls.anonymous, "active-batch", body).statusCode()).isEqualTo(401);
        assertThat(postMembers(tls.service, "active-batch?product_code=FORM", body).statusCode()).isEqualTo(400);
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", tenant);
        assertThat(postMembers(tls.service, "active-batch", body).statusCode()).isEqualTo(403);
    }

    @Test
    void activeBatchFailsAsAWholeWhenGuardedAndHasItsOwnRateLimit() throws Exception {
        UUID first = add(tenant, "13670993201", "First", null, "ACTIVE");
        UUID second = add(tenant, "13670993202", "Second", null, "ACTIVE");
        String body = json.writeValueAsString(Map.of("account_ids", List.of(first, second)));
        for (String key : List.of("iam:tenant:" + tenant, "iam:entitlement:" + tenant + ":FORM",
                "iam:account:ver:" + second, stateKey(jdbc, second, tenant))) {
            jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, UUID.randomUUID());
            var response = postMembers(tls.service, "active-batch", body);
            assertThat(response.statusCode()).as(key).isEqualTo(503);
            assertThat(json.readTree(response.body()).get("code").asText()).isEqualTo("AUTH_STATE_UNAVAILABLE");
            assertThat(response.body()).doesNotContain("items", first.toString(), second.toString());
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        }
        var items = json.readTree(postMembers(tls.service, "active-batch", body).body()).get("items");
        assertThat(items.findValuesAsText("display_name")).containsExactlyInAnyOrder("First", "Second");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE account_id=?", second);
        String key = stateKey(jdbc, second, tenant);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)", key, UUID.randomUUID());
        assertThat(postMembers(tls.service, "active-batch", body).statusCode()).isEqualTo(503);
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        assertThat(json.readTree(postMembers(tls.service, "active-batch", body).body()).get("items")
                .findValuesAsText("display_name")).containsExactly("First");
        redis.opsForValue().set(ACTIVE_COUNTER, "120", java.time.Duration.ofSeconds(40));
        assertThat(postMembers(tls.service, "active-batch", body).statusCode()).isEqualTo(429);
        assertThat(batch(tls.service, body).statusCode()).isEqualTo(200);
    }

    @Test
    void searchAndBatchWriteUtf8WhenAcceptHasACompatibleAlternative() throws Exception {
        UUID id = add(tenant, "13855550000", "小明", null, "ACTIVE");
        String path = "https://127.0.0.1:" + port + "/internal/iam/tenants/" + tenant + "/members";
        String body = json.writeValueAsString(Map.of("account_ids", List.of(id)));
        var search = HttpRequest.newBuilder(URI.create(path));
        var batch = HttpRequest.newBuilder(URI.create(path + "/batch")).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        for (var request : List.of(search, batch)) {
            for (String accept : List.of("application/json;charset=ISO-8859-1, application/json;q=0.9",
                    "application/json;charset=UTF-16LE, application/json;q=0.9", "application/json;charset=UTF8")) {
                var response = tls.service.send(request.setHeader("Accept", accept).build(),
                        HttpResponse.BodyHandlers.ofByteArray());
                assertThat(response.statusCode()).as(accept).isEqualTo(200);
                assertThat(new String(response.body(), StandardCharsets.UTF_8)).contains("小明");
            }
            for (String charset : List.of("ISO-8859-1", "UTF-16LE")) {
                var rejected = tls.service.send(request.setHeader("Accept", "application/json;charset=" + charset).build(),
                        HttpResponse.BodyHandlers.ofString());
                assertThat(rejected.statusCode()).as(charset).isEqualTo(406);
                assertThat(json.readTree(rejected.body()).get("code").asText()).isEqualTo("INVALID_REQUEST");
            }
        }
    }

    @Test
    void batchRequiresUtf8EvenWithoutAnExplicitCharset() throws Exception {
        String body = json.writeValueAsString(Map.of("account_ids", List.of(UUID.randomUUID())));
        var uri = URI.create("https://127.0.0.1:" + port + "/internal/iam/tenants/" + tenant + "/members/batch");
        var request = HttpRequest.newBuilder(uri).header("Content-Type", "application/json");
        for (var charset : List.of(StandardCharsets.UTF_16LE, StandardCharsets.UTF_16, Charset.forName("UTF-32BE"))) {
            var response = tls.service.send(request.POST(HttpRequest.BodyPublishers.ofString(body, charset)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).as(charset.name()).isEqualTo(400);
            assertThat(json.readTree(response.body()).get("code").asText()).isEqualTo("INVALID_REQUEST");
        }
        var wrongHeader = request.setHeader("Content-Type", "application/json;charset=UTF-16LE")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        assertThat(tls.service.send(wrongHeader, HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(400);
        assertThat(batch(tls.service, "\uFEFF" + body).statusCode()).isEqualTo(200);
    }

    @Test
    void historicalBatchIsScopedEvenWhenBothTenantsSubscribeAndShareAnAccount() throws Exception {
        UUID other = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('second','Second') RETURNING tenant_id
                """, UUID.class);
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at)
                SELECT ?,id,now() FROM iam_product WHERE product_code='FORM'
                """, other);
        UUID dedicated = add(tenant, null, "Dedicated", null, "ACTIVE");
        UUID active = add(tenant, "13922226666", "Employee", null, "ACTIVE");
        UUID disabled = add(tenant, "13922223333", "Former", null, "DISABLED");
        UUID removed = add(tenant, "13922224444", "Global", "Local", "REMOVED");
        UUID foreign = add(other, "13922225555", "Foreign", null, "ACTIVE");
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,member_name) VALUES (?,?,'Foreign alias')",
                removed, other);
        String request = json.writeValueAsString(Map.of("account_ids",
                List.of(removed, foreign, dedicated, active, UUID.randomUUID(), disabled)));
        var response = batch(tls.service, request);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control").orElseThrow()).contains("no-store");
        assertThat(json.readTree(response.body())).containsExactlyInAnyOrder(
                json.readTree("""
                        {"account_id":"%s","display_name":"Local","phone_masked":"139****4444","member_status":"REMOVED"}
                        """.formatted(removed)),
                json.readTree("""
                        {"account_id":"%s","display_name":"Former","phone_masked":"139****3333","member_status":"DISABLED"}
                        """.formatted(disabled)),
                json.readTree("""
                        {"account_id":"%s","display_name":"Employee","phone_masked":"139****6666","member_status":"ACTIVE"}
                        """.formatted(active)));
        assertThat(jdbc.queryForMap("""
                SELECT service_id,target,result,summary FROM iam_audit_log WHERE tenant_id=? AND action='MEMBER_BATCH'
                """, tenant)).containsEntry("service_id", "form-api").containsEntry("result", "SUCCESS")
                .containsEntry("target", "FORM").containsEntry("summary", null);
        assertThat(search("").get("total").asInt()).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                AND status='REMOVED' AND removed_at IS NOT NULL AND membership_version=1
                """, Integer.class, removed, tenant)).isOne();
        assertThat(batch(tls.anonymous, request).statusCode()).isEqualTo(401);
        jdbc.update("UPDATE iam_tenant SET status='DISABLED' WHERE tenant_id=?", tenant);
        assertThat(batch(tls.service, request).statusCode()).isEqualTo(403);
    }

    @Test
    void batchRequiresExactlyOneArrayOfOneToTwoHundredDistinctUuids() throws Exception {
        var ids = new ArrayList<UUID>();
        for (int i = 0; i < 200; i++) {
            ids.add(UUID.randomUUID());
        }
        String valid = json.writeValueAsString(Map.of("account_ids", ids));
        var response = batch(tls.service, valid);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("[]");
        assertThat(postMembers(tls.service, "active-batch", valid).body()).isEqualTo("{\"items\":[]}");
        ids.add(UUID.randomUUID());
        var single = json.writeValueAsString(List.of(ids.getFirst()));
        assertThat(batch(tls.service, "{\"account_ids\":" + single + "}").statusCode()).isEqualTo(200);
        for (String invalid : List.of("", "{", "null", "[]", "{}", "{\"account_ids\":[]}",
                "{\"account_ids\":[null]}", "{\"account_ids\":[1]}", "{\"account_ids\":[\"1-1-1-1-1\"]}",
                "{\"account_ids\":" + single + ",\"tenant_id\":null}",
                "{\"account_ids\":" + single + ",\"account_ids\":" + single + "}", valid + "{}",
                json.writeValueAsString(Map.of("account_ids", List.of("ABCDEF01-1111-1111-1111-111111111111"))),
                json.writeValueAsString(Map.of("account_ids", List.of(ids.getFirst(), ids.getFirst()))),
                json.writeValueAsString(Map.of("account_ids", ids)))) {
            for (String operation : List.of("batch", "active-batch")) {
                var rejected = postMembers(tls.service, operation, invalid);
                assertThat(rejected.statusCode()).as(rejected.body()).isEqualTo(400);
                assertThat(json.readTree(rejected.body()).get("code").asText()).isEqualTo("INVALID_REQUEST");
            }
        }
    }

    @Test
    void batchRoutingErrorsUseUtf8WithMixedAccept() throws Exception {
        var uri = URI.create("https://127.0.0.1:" + port + "/internal/iam/tenants/" + tenant + "/members/batch");
        var request = HttpRequest.newBuilder(uri).header("Content-Type", "text/plain")
                .header("Accept", "application/json;charset=UTF-16LE, application/json;q=0.9")
                .POST(HttpRequest.BodyPublishers.ofString("{}")).build();
        var response = tls.service.send(request, HttpResponse.BodyHandlers.ofByteArray());
        assertThat(response.statusCode()).isEqualTo(415);
        var error = json.readTree(new String(response.body(), StandardCharsets.UTF_8));
        assertThat(error.path("code").asText()).isEqualTo("INVALID_REQUEST");
        assertThat(error.path("request_id").asText()).isNotBlank();
    }

    @Test
    void malformedQueryCannotSilentlyDropFilters() throws Exception {
        add(tenant, null, "Other", null, "ACTIVE");
        // URI 和 HttpClient 会拒绝非法转义，用 TLS 连接直接发送原始请求行。
        for (String query : List.of("keyword=Alice%", "size=1%ZZ")) {
            try (var socket = tls.service.sslContext().getSocketFactory().createSocket("127.0.0.1", port)) {
                socket.setSoTimeout(5000);
                String request = "GET /internal/iam/tenants/" + tenant + "/members?" + query
                        + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n";
                socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
                var response = new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                assertThat(response).as(query).startsWith("HTTP/1.1 400 ").contains("INVALID_REQUEST");
            }
        }
        assertThat(search("?keyword=%25").path("total").asInt()).isZero();
    }

    private UUID relation(UUID account) {
        return jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE account_id=?", UUID.class, account);
    }

    private HttpResponse<String> relationRequest(HttpClient client, String path, String body) throws Exception {
        var uri = URI.create("https://127.0.0.1:" + port + "/internal/iam/tenants/" + tenant + "/memberships/" + path);
        var request = HttpRequest.newBuilder(uri);
        if (body != null) request.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> grant(HttpClient client, UUID id) throws Exception {
        return relationRequest(client, id + "/invitation-grant", null);
    }

    private String ids(List<UUID> ids) throws Exception {
        return json.writeValueAsString(Map.of("membership_ids", ids));
    }

    private Map<UUID, JsonNode> verify(HttpClient client, List<UUID> ids) throws Exception {
        var response = relationRequest(client, "verify", ids(ids));
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        var result = new java.util.HashMap<UUID, JsonNode>();
        for (var row : json.readTree(response.body()).required("items")) {
            UUID id = UUID.fromString(row.required("membership_id").asText());
            assertThat(result.put(id, row)).isNull();
            assertThat(row.size()).isEqualTo("UNKNOWN".equals(row.required("membership_status").asText()) ? 2 : 8);
        }
        assertThat(result.keySet()).containsExactlyInAnyOrderElementsOf(ids);
        return result;
    }

    @Test
    void verifiesMixedRelationsInOneQueryPerBatch() throws Exception {
        UUID employee = add(tenant, "13680000001", "Alice", "本地名", "ACTIVE");
        UUID active = relation(employee);
        UUID disabled = relation(add(tenant, "13680000002", "暂停", null, "DISABLED"));
        UUID removed = relation(add(tenant, "13680000003", "历史", null, "REMOVED"));
        UUID global = relation(add(tenant, "13680000004", "账号", null, "ACTIVE"));
        UUID admin = relation(add(tenant, null, "专用", null, "ACTIVE"));
        UUID other = jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('remote','B') RETURNING tenant_id",
                UUID.class);
        UUID foreign = relation(add(other, "13680000005", "外部", null, "ACTIVE"));
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE phone='13680000004'");
        var mixed = new ArrayList<>(List.of(removed, admin, global, active, foreign, disabled));
        while (mixed.size() < 200) mixed.add(UUID.randomUUID());
        var single = verify(tls.service, List.of(active)).get(active);
        var result = verify(tls.service, mixed);
        assertThat(result.get(active)).isEqualTo(single);
        assertThat(single.required("admin_version").asLong()).isOne();
        assertThat(single.required("display_name").asText()).isEqualTo("本地名");
        assertThat(single.required("product_admin").asBoolean()).isFalse();
        assertThat(result.get(global).required("account_status").asText()).isEqualTo("DISABLED");
        assertThat(result.get(global).required("membership_status").asText()).isEqualTo("ACTIVE");
        assertThat(result.get(disabled).required("membership_status").asText()).isEqualTo("DISABLED");
        assertThat(result.get(removed).required("membership_status").asText()).isEqualTo("REMOVED");
        for (UUID id : List.of(admin, foreign, mixed.getLast())) assertThat(result.get(id).size()).isEqualTo(2);
        long queries = org.mockito.Mockito.mockingDetails(jdbc).getInvocations().stream()
                .filter(call -> call.getMethod().getName().equals("query")
                        // JdbcTemplate 的其他重载会在内部继续委托，只计业务调用的入口。
                        && call.getMethod().getParameterTypes()[1] == org.springframework.jdbc.core.RowCallbackHandler.class
                        && call.getArgument(0).toString().contains("WITH people AS")).count();
        assertThat(queries).isEqualTo(2);
        for (UUID id : List.of(removed, disabled, global, admin, foreign, mixed.getLast())) {
            var missing = grant(tls.service, id);
            assertThat(missing.statusCode()).isEqualTo(404);
            assertThat(missing.body()).contains("MEMBERSHIP_NOT_FOUND");
        }
        var grant = json.readTree(grant(tls.service, active).body());
        assertThat(grant.size()).isEqualTo(3);
        assertThat(grant.required("invitation_id").isNull()).isTrue();
        assertThat(grant.required("account_id").asText()).isEqualTo(employee.toString());
    }

    @Test
    void productCertificateSelectsCurrentGrantAndNextReadSeesRevocation() throws Exception {
        var person = add(tenant, "13680000006", "员工", null, "ACTIVE");
        var id = relation(person);
        var ids = List.of(id);
        assertThat(relationRequest(tls.other, "verify", ids(ids)).statusCode()).isEqualTo(403);
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('OTHER','Q') ON CONFLICT DO NOTHING");
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) SELECT ?,id,now() FROM iam_product WHERE product_code='OTHER'", tenant);
        jdbc.update("""
                INSERT INTO iam_product_admin(tenant_id,product_id,membership_id,account_id,admin_version,granted_at,granted_by)
                SELECT ?,id,?,?,2,now(),? FROM iam_product WHERE product_code='FORM'
                """, tenant, id, person, person);
        var invitation = jdbc.queryForObject("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,inviter_account_id,token_hash,status,accepted_account_id,accepted_at)
                VALUES (?,'13680000006',?,repeat('c',64),'ACCEPTED',?,now()) RETURNING invitation_id
                """, UUID.class, tenant, person, person);
        jdbc.update("INSERT INTO iam_invitation_product SELECT ?,id,1 FROM iam_product WHERE product_code='FORM'", invitation);
        jdbc.update("UPDATE iam_account_tenant SET join_invitation_id=? WHERE id=?", invitation, id);
        assertThat(grant(tls.service, id).body()).contains(invitation.toString());
        assertThat(json.readTree(grant(tls.other, id).body()).required("invitation_id").isNull()).isTrue();
        assertThat(verify(tls.service, ids).get(id).required("product_admin").asBoolean()).isTrue();
        assertThat(verify(tls.other, ids).get(id).required("product_admin").asBoolean()).isFalse();
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?", id);
        assertThat(verify(tls.service, ids).get(id).required("product_admin").asBoolean()).isFalse();
        jdbc.update("UPDATE iam_account_tenant SET status='ACTIVE' WHERE id=?", id);
        jdbc.update("UPDATE iam_product_admin SET revoked_at=now(),revoked_by=?,admin_version=3 WHERE membership_id=?", person, id);
        var revoked = verify(tls.service, ids).get(id);
        assertThat(revoked.required("product_admin").asBoolean()).isFalse();
        assertThat(revoked.required("admin_version").asLong()).isEqualTo(3);
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", tenant);
        assertThat(relationRequest(tls.service, "verify", ids(ids)).statusCode()).isEqualTo(403);
        assertThat(grant(tls.service, id).statusCode()).isEqualTo(403);
        assertThat(jdbc.queryForList("""
                SELECT DISTINCT target FROM iam_audit_log WHERE tenant_id=? AND action='MEMBERSHIP_VERIFY'
                AND result='SUCCESS' AND actor_id IS NULL AND membership_id IS NULL
                """, String.class, tenant)).containsExactlyInAnyOrder("FORM", "OTHER");
    }

    @Test
    void malformedAndUnavailableVerificationNeverFallBackToDirectory() throws Exception {
        var account = add(tenant, "13680000007", "员工", null, "ACTIVE");
        var id = relation(account);
        String body = ids(List.of(id, UUID.randomUUID()));
        for (var bad : List.of("{}", body + "{}", ids(List.of()), ids(List.of(id, id)),
                body.replace("membership_ids", "account_ids"), body.replace("{", "{\"membership_ids\":[],"),
                body.replace("[", "[null,"), ids(java.util.stream.Stream.generate(UUID::randomUUID).limit(201).toList()))) {
            assertThat(relationRequest(tls.service, "verify", bad).statusCode()).isEqualTo(400);
        }
        assertThat(relationRequest(tls.service, "verify?product_code=FORM", body).statusCode()).isEqualTo(400);
        assertThat(relationRequest(tls.anonymous, "verify", body).statusCode()).isEqualTo(401);
        assertThat(relationRequest(tls.denied, "verify", body).statusCode()).isEqualTo(403);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                stateKey(jdbc, account, tenant), UUID.randomUUID());
        assertThat(relationRequest(tls.service, "verify", body).statusCode()).isEqualTo(503);
        assertThat(grant(tls.service, id).statusCode()).isEqualTo(503);
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", stateKey(jdbc, account, tenant));
        String key = "iam:limit:verify:form-api";
        redis.opsForValue().set(key, "37", java.time.Duration.ofSeconds(40));
        var limited = relationRequest(tls.service, "verify", body);
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).isPresent();
        assertThat(get(tls.service, tenant.toString(), "").statusCode()).isEqualTo(200);
        redis.opsForValue().set(key, "not-a-number");
        assertThat(relationRequest(tls.service, "verify", body).statusCode()).isEqualTo(503);
    }

    @Test
    void managementCommitVisibleToNextCertificateRead(@Autowired com.iam.token.RefreshTokenStore sessions)
            throws Exception {
        UUID admin = add(tenant, null, "专用管理员", null, "ACTIVE");
        UUID employee = add(tenant, "13680000008", "甲", null, "ACTIVE");
        UUID id = relation(employee);
        UUID product = jdbc.queryForObject("SELECT id FROM iam_product WHERE product_code='FORM'", UUID.class);
        var client = new org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository(jdbc)
                .findByClientId("iam-admin-web");
        var session = sessions.create(new com.iam.token.RefreshTokenStore.NewSession(UUID.randomUUID(), admin, 1,
                tenant, com.iam.support.Memberships.current(jdbc, admin, tenant), "IAM_ADMIN",
                client, "WEB", java.util.Set.of("openid", "tenant"), "test"), jwt -> {});
        String path = "https://127.0.0.1:" + port + "/api/admin/tenants/" + tenant;
        var put = HttpRequest.newBuilder(URI.create(path + "/subscribed-products/" + product + "/admins"))
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + session.accessToken().getTokenValue());
        for (int version = 1; version <= 3; version++) {
            boolean grant = version != 2;
            String body = json.writeValueAsString(Map.of("roster_version", version,
                    "membership_ids", grant ? List.of(id) : List.of()));
            var saved = tls.anonymous.send(put.PUT(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(saved.statusCode()).as(saved.body()).isEqualTo(200);
            long start = System.nanoTime();
            JsonNode row = verify(tls.service, List.of(id)).get(id);
            assertThat(row.required("product_admin").asBoolean()).isEqualTo(grant);
            assertThat(row.required("admin_version").asLong()).isEqualTo(version + 1);
            System.out.printf("M2 roster=%d effective=%s next-read-us=%d%n", version + 1, grant,
                    (System.nanoTime() - start) / 1000);
        }
        var remove = HttpRequest.newBuilder(URI.create(path + "/memberships/" + id + "?expected_version=1"))
                .header("Authorization", "Bearer " + session.accessToken().getTokenValue()).DELETE().build();
        assertThat(tls.anonymous.send(remove, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(204);
        JsonNode old = verify(tls.service, List.of(id)).get(id);
        assertThat(old.required("membership_status").asText()).isEqualTo("REMOVED");
        assertThat(old.required("product_admin").asBoolean()).isFalse();
        assertThat(old.required("admin_version").asLong()).isEqualTo(5);
        UUID next = jdbc.queryForObject("INSERT INTO iam_account_tenant(tenant_id,account_id) VALUES (?,?) RETURNING id",
                UUID.class, tenant, employee);
        var history = verify(tls.service, List.of(next, id));
        assertThat(history.get(id)).isEqualTo(old);
        assertThat(history.get(next).required("admin_version").asLong()).isOne();
        assertThat(history.get(next).required("product_admin").asBoolean()).isFalse();
    }

    @Test
    void localVerificationBatchesAndQuota() throws Exception {
        var list = new ArrayList<UUID>();
        list.add(relation(add(tenant, "13680000009", "批量", null, "ACTIVE")));
        while (list.size() < 200) list.add(UUID.randomUUID());
        String payload = ids(list);
        // 本机 TLS 测试样本，记录分位数，不把机器速度写成生产门槛。
        var micros = new ArrayList<Long>();
        try (var workers = java.util.concurrent.Executors.newFixedThreadPool(4)) {
            var requests = new ArrayList<java.util.concurrent.Future<Long>>();
            for (int i = 0; i < 37; i++) {
                requests.add(workers.submit(() -> {
                    long start = System.nanoTime();
                    var response = relationRequest(tls.service, "verify", payload);
                    long elapsed = System.nanoTime() - start;
                    assertThat(response.statusCode()).isEqualTo(200);
                    assertThat(json.readTree(response.body()).required("items").size()).isEqualTo(200);
                    return elapsed / 1000;
                }));
            }
            for (var request : requests) micros.add(request.get(15, java.util.concurrent.TimeUnit.SECONDS));
        }
        micros.sort(Long::compare);
        var limited = relationRequest(tls.service, "verify", payload);
        assertThat(limited.statusCode()).isEqualTo(429);
        String requestId = json.readTree(limited.body()).required("request_id").asText();
        assertThat(UUID.fromString(requestId).toString()).isEqualTo(requestId);
        System.out.printf("M2 verify concurrency=4 batches=37 ids=200 p95-us=%d p99-us=%d next=%d request=%s…%n",
                micros.get(35), micros.get(36), limited.statusCode(), requestId.substring(0, 8));
        assertThat(get(tls.service, tenant.toString(), "").statusCode()).isEqualTo(200);
    }
}
