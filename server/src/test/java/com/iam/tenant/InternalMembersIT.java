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
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired ObjectMapper json;
    UUID tenant;

    @DynamicPropertySource
    static void internal(DynamicPropertyRegistry registry) {
        tls.configure(registry);
    }

    @BeforeEach
    void subscribe() {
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
                    {"account_id":"%s","display_name":"Shop A","phone_masked":"138****9876","member_status":"ACTIVE"}
                    """.formatted(id)));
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
}
