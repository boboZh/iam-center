package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = "iam.legacy.product-admin-enabled=true")
class ProductAdminApiIT extends WebAuthFixture {
    UUID tenant, first, second;
    String token, path, roster;

    @BeforeEach
    void setup() {
        tenant = tenantAdmin();
        token = adminToken(tenant);
        path = "/api/admin/tenants/" + tenant + "/subscribed-products";
        roster = path + "/" + product + "/admins";
        first = employee(tenant);
        second = employee(tenant);
    }

    private UUID employee(UUID company) {
        return jdbc.queryForObject("""
                WITH person AS (INSERT INTO iam_account(phone,display_name,account_type)
                    VALUES (?,'员工','PERSONAL') RETURNING account_id)
                INSERT INTO iam_account_tenant(account_id,tenant_id)
                    SELECT account_id,? FROM person RETURNING id
                """, UUID.class, Long.toString(PHONES.incrementAndGet()), company);
    }

    private HttpResponse<String> put(String body, String accept) throws Exception {
        return put(body.getBytes(StandardCharsets.UTF_8), "application/json", accept);
    }

    private HttpResponse<String> put(byte[] body, String contentType, String accept) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + roster))
                .header("Authorization", "Bearer " + token).header("Content-Type", contentType)
                .header("Accept", accept).PUT(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private String save(int status, long version, UUID... ids) throws Exception {
        var response = put(json.writeValueAsString(Map.of("roster_version", version, "membership_ids", ids)),
                "application/json");
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        return response.body();
    }

    @Test
    void staleEditorCannotOverwriteOtherChanges() throws Exception {
        var empty = get(roster, token, null);
        assertThat(empty.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(json.readTree(empty.body()).required("items").size()).isZero();
        assertThat(save(200, 1, first)).contains("\"admin_version\":2");
        var both = save(200, 2, first, second);
        assertThat(save(409, 2, second)).contains("RESOURCE_CONFLICT");
        assertThat(get(roster, token, null).body()).isEqualTo(both);
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?", first);
        assertThat(get(path, token, null).body()).contains("\"admin_count\":2", "\"expires_at\":null");
        assertThat(save(200, 3, first)).contains("\"membership_status\":\"DISABLED\"");
        assertThat(save(200, 4)).contains("\"items\":[]");
        assertThat(save(409, 5, first)).contains("RESOURCE_CONFLICT");
        assertThat(save(200, 5, second)).contains("\"admin_version\":4");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log d JOIN iam_audit_log r USING(request_id,tenant_id)
                WHERE d.action='PRODUCT_ADMIN_GRANT' AND r.action='ADMIN_ROSTER_PUT'
                  AND r.result='SUCCESS' AND d.tenant_id=? AND r.target=? AND d.actor_id=?
                """, Integer.class, tenant, product.toString(), account)).isEqualTo(3);
    }

    @Test
    void eligibilityScopeAndWindow() throws Exception {
        assertThat(get(path, independentPlatformToken(), null).statusCode()).isEqualTo(403);
        var other = subscribedTenant();
        assertThat(get(path.replace(tenant.toString(), other.toString()), token, null).statusCode()).isEqualTo(403);
        assertThat(get(path + "/" + UUID.randomUUID() + "/admins", token, null).statusCode()).isEqualTo(403);
        save(409, 1, employee(other));
        save(409, 1, jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE account_id=?", UUID.class, account));
        save(200, 1, first);
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=?,expires_at=? WHERE tenant_id=?",
                Timestamp.from(clock.instant()), Timestamp.from(clock.instant().plusSeconds(2)), tenant);
        assertThat(get(path, token, null).body()).contains(product.toString());
        clock.advance(Duration.ofSeconds(2));
        assertThat(get(path, token, null).body()).isEqualTo("{\"items\":[]}");
        assertThat(get(roster, token, null).statusCode()).isEqualTo(403);
        assertThat(save(403, 2)).contains("PRODUCT_NOT_SUBSCRIBED");
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=NULL WHERE tenant_id=?", tenant);
        assertThat(get(roster, token, null).body()).contains(first.toString());
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        assertThat(get(path, token, null).body()).isEqualTo("{\"items\":[]}");
        assertThat(get(roster, token, null).statusCode()).isEqualTo(403);
    }

    @Test
    void rejectsInvalidRequestsBeforeWrite() throws Exception {
        String valid = "{\"roster_version\":1,\"membership_ids\":[\"" + first + "\"]}";
        for (String invalid : List.of("{}", valid + "{}", valid.replace(":1", ":\"1\""),
                valid.replace(":1", ":1.0"), valid.replace(":1", ":0"), valid.replace(":1", ":9007199254740992"),
                valid.replace(":1", ":1,\"roster_version\":1"), valid.replace(":1", ":1,\"roles\":[]"),
                valid.replace(first.toString(), "bad"), valid.replace("[", "[false,"))) {
            assertThat(put(invalid, "application/json").statusCode()).as(invalid).isEqualTo(400);
        }
        save(400, 1, first, first);
        assertThat(get(roster + "?extra=1", token, null).statusCode()).isEqualTo(400);
        assertThat(put(valid, "text/plain").statusCode()).isEqualTo(406);
        assertThat(get(roster, token, null).body()).contains("\"roster_version\":1", "\"items\":[]");
    }

    @Test
    void requiresUtf8BeforeReplacingRoster() throws Exception {
        String valid = json.writeValueAsString(Map.of("roster_version", 1, "membership_ids", List.of(first)));
        for (String encoding : List.of("UTF-16", "UTF-16LE", "UTF-16BE", "UTF-32LE", "UTF-32BE")) {
            rejectBody(valid.getBytes(encoding), "application/json");
        }
        rejectBody(valid.getBytes(StandardCharsets.UTF_16LE), "application/json;charset=UTF-8");
        rejectBody(valid.getBytes(StandardCharsets.UTF_8), "application/json;charset=UTF-16LE");
        rejectBody(new byte[0], "application/json");
        rejectBody("null".getBytes(StandardCharsets.UTF_8), "application/json");
        rejectBody("{".getBytes(StandardCharsets.UTF_8), "application/json");
        byte[] malformed = (valid + " ").getBytes(StandardCharsets.UTF_8);
        malformed[malformed.length - 1] = (byte) 0xc3;
        rejectBody(malformed, "application/json");
        assertThat(get(roster, token, null).body()).contains("\"roster_version\":1", "\"items\":[]");

        var accepted = put(("\uFEFF" + valid).getBytes(StandardCharsets.UTF_8),
                "application/json;charset=UTF-8", "application/json");
        assertThat(accepted.statusCode()).as(accepted.body()).isEqualTo(200);
        assertThat(accepted.body()).contains("\"roster_version\":2", first.toString());
    }

    private void rejectBody(byte[] body, String contentType) throws Exception {
        var response = put(body, contentType, "application/json");
        assertThat(response.statusCode()).as(response.body()).isEqualTo(400);
        assertThat(json.readTree(response.body()).required("code").asText()).isEqualTo("INVALID_REQUEST");
    }

    @Test
    void guardNeverAppearsAsEmptyRoster() throws Exception {
        save(200, 1, first);
        jdbc.update("""
                INSERT INTO iam_auth_state_guard(state_key,operation_id,existed_before)
                SELECT 'iam:membership:' || account_id || ':' || tenant_id || ':' || id, gen_random_uuid(), true
                FROM iam_account_tenant WHERE id=?
                """, first);
        assertThat(get(roster, token, null).statusCode()).isEqualTo(503);
        assertThat(save(503, 2)).contains("AUTH_STATE_UNAVAILABLE");
    }
}
