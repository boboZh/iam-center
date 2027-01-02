package com.iam.admin.org;

import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.org.query.NodeQueryService;
import com.iam.org.query.NodeQueryService.Scope;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@Import(NodeQueryIT.Time.class)
class NodeQueryIT extends ContainerIntegrationTest {
    @TestConfiguration
    static class Time {
        @Bean @Primary
        AdjustableClock adjustableClock(Clock clock) {
            return new AdjustableClock(clock.instant());
        }
    }

    @Autowired JdbcTemplate jdbc;
    @Autowired NodeQueryService nodes;
    @Autowired ApplicationContext context;
    @Autowired AdjustableClock clock;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String CONTEXT = "X-Context-Version";
    private static final Cookie WORKSPACE = new Cookie("__Host-iam-workspace", "isolated");
    private final UUID account = UUID.randomUUID();
    private final UUID member = UUID.randomUUID();
    private UUID session = UUID.randomUUID();
    private UUID role = UUID.randomUUID();
    private long authzVersion = 1;
    private String version = "1";
    private Set<UUID> roots;
    private UUID tenant, hq, east, area, west, first, second, sibling, foreign;
    private String url;
    private MockMvc mvc;

    @BeforeEach
    void setup() {
        tenant = tenant();
        hq = node(tenant, null, "HQ", "总部");
        east = node(tenant, hq, "REGION", "East");
        area = node(tenant, east, "AREA", "Section");
        west = node(tenant, hq, "REGION", "West");
        first = store(tenant, area, "E-100");
        second = store(tenant, area, "E-200");
        sibling = store(tenant, west, "A-001");
        UUID other = tenant();
        foreign = store(other, node(other, null, "HQ", "Elsewhere"), "E-100");
        roots = Set.of(east);
        url = "/api/v2/tenants/" + tenant + "/nodes";

        // 仅手工挂到隔离的 MVC，应用上下文中没有伪造的工作区入口。
        OrgReadAccess access = (request, tenantId, contextVersion, csrf) -> {
            assertThat(TransactionSynchronizationManager.isCurrentTransactionReadOnly()).isTrue();
            if (request.getCookies() == null || !Arrays.asList(request.getCookies()).contains(WORKSPACE)) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            if ("POST".equals(request.getMethod()) && !"csrf".equals(csrf)) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
            return new Scope(tenant, account, member, session, role, version, authzVersion, roots);
        };
        mvc = MockMvcBuilders.standaloneSetup(new NodeQueryController(access, nodes))
                .setControllerAdvice(new GlobalExceptionHandler()).build();
    }

    @Test
    void registeredRoutesAndWorkspaceIsRequiredOnEveryRead() throws Exception {
        assertThat(context.getBeansOfType(OrgReadAccess.class)).hasSize(1);
        assertThat(context.getBeansOfType(NodeQueryController.class)).hasSize(1);
        error(get(url).header(CONTEXT, "1"), 401, "SESSION_REVOKED");
        error(get(url + "/" + east).header(CONTEXT, "1"), 401, "SESSION_REVOKED");
        error(post(url + "/batch").contentType("application/json").content(body(first))
                .header(CONTEXT, "1").header("X-CSRF-Token", "csrf"), 401, "SESSION_REVOKED");
        error(get(url.replace(tenant.toString(), UUID.randomUUID().toString())).cookie(WORKSPACE)
                .header(CONTEXT, "1"), 403, "ACCESS_DENIED");
        error(get(url).cookie(WORKSPACE), 400, "INVALID_REQUEST");
        error(list().header(CONTEXT, "2"), 400, "INVALID_REQUEST");
        error(get(url).cookie(WORKSPACE).header(CONTEXT, "2"), 409, "ROLE_CONTEXT_CHANGED");
        error(batchRequest(body(first)), 400, "INVALID_REQUEST");
        error(batchRequest(body(first)).header("X-CSRF-Token", "bad"), 403, "ACCESS_DENIED");
    }

    @Test
    void visibleRootsDirectChildrenAndLiteralSearchStayInScope() throws Exception {
        roots = Set.of(east, area, foreign);
        assertIds(ok(list()), east);
        assertIds(ok(list().param("parent_id", east.toString())), area);
        assertIds(ok(list().param("parent_id", east.toString()).param("kind", "STORE")));
        assertIds(ok(list().param("query", "e-10")), first);
        assertIds(ok(list().param("query", "%")));
        assertIds(ok(list().param("query", "A-001")));
        assertIds(ok(list().param("kind", "STORE").param("query", "同名")), orderedStores());
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", second);
        assertIds(ok(list().param("kind", "STORE").param("status", "DISABLED")), second);
        assertIds(ok(list().param("parent_id", area.toString()).param("status", "ACTIVE")), first);
        roots = Set.of(east, west);
        JsonNode page = ok(list().param("limit", "1"));
        assertIds(page, east);
        assertIds(ok(list().param("limit", "1").param("cursor", page.get("next_cursor").asText())), west);
        roots = Set.of(hq);
        role = null;
        JsonNode root = ok(list());
        assertIds(root, hq);
        assertThat(root.at("/items/0").has("parent_id")).isFalse();
        assertThat(root.at("/items/0").has("store_code")).isFalse();
        assertIds(ok(list().param("parent_id", hq.toString())), east, west);
    }

    @Test
    void branchPagesDefaultToThirtyAndStopAtOneHundred() throws Exception {
        jdbc.update("""
                INSERT INTO iam_org_node(tenant_id, parent_id, kind, name)
                SELECT ?, ?, 'DEPARTMENT', 'Dept-' || lpad(i::text, 3, '0') FROM generate_series(1, 101) i
                """, tenant, east);
        var firstPage = ok(list().param("parent_id", east.toString()).param("kind", "DEPARTMENT"));
        assertThat(firstPage.get("items")).hasSize(30);
        var next = ok(list().param("parent_id", east.toString()).param("kind", "DEPARTMENT")
                .param("cursor", firstPage.get("next_cursor").asText()));
        assertThat(next.at("/items/0/name").asText()).isEqualTo("Dept-031");
        var large = ok(list().param("parent_id", east.toString()).param("kind", "DEPARTMENT").param("limit", "100"));
        assertThat(large.get("items")).hasSize(100);
        assertThat(large.has("next_cursor")).isTrue();
    }

    @Test
    void detailAndBatchClipHiddenAncestorsButInheritTheirStatus() throws Exception {
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", east);
        jdbc.update("UPDATE iam_store SET planned_opening_date='2027-01-02' WHERE store_id=?", first);
        roots = Set.of(area);
        var one = ok(detail(first));
        assertThat(one.get("parent_id").asText()).isEqualTo(area.toString());
        assertThat(one.get("status").asText()).isEqualTo("ACTIVE");
        assertThat(one.get("effective_status").asText()).isEqualTo("DISABLED");
        assertThat(one.get("revision").asLong()).isOne();
        assertThat(one.get("directory_version").asLong()).isOne();
        assertThat(one.get("store_code").asText()).isEqualTo("E-100");
        assertThat(one.get("lifecycle_stage").asText()).isEqualTo("PREPARING");
        assertThat(one.get("planned_opening_date").asText()).isEqualTo("2027-01-02");
        assertThat(one.get("actual_opening_date").isNull()).isTrue();
        assertThat(one.get("ancestor_path")).isEqualTo(JSON.valueToTree(List.of(
                Map.of("id", area, "kind", "AREA", "name", "Section"))));
        JsonNode batch = ok(batch(body(second, sibling, first, foreign, UUID.randomUUID())));
        assertIds(batch, second, first);
        assertThat(batch.at("/items/1")).isEqualTo(one);
        assertThat(batch.at("/items/0/planned_opening_date").isNull()).isTrue();
        assertThat(batch.has("next_cursor")).isFalse();
        jdbc.update("UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?", area);
        roots = Set.of(hq);
        JsonNode archived = ok(detail(first));
        assertThat(archived.path("effective_status").asText()).isEqualTo("ARCHIVED");
        assertThat(archived.get("ancestor_path")).extracting(n -> n.path("id").asText())
                .containsExactly(hq.toString(), east.toString(), area.toString());
    }

    @Test
    void hiddenParentSiblingForeignAndAbsentNodesAreIndistinguishable() throws Exception {
        for (UUID hidden : List.of(hq, west, sibling, foreign, UUID.randomUUID())) {
            error(detail(hidden), 404, "NOT_FOUND");
            error(list().param("parent_id", hidden.toString()), 404, "NOT_FOUND");
            assertIds(ok(batch(body(hidden))));
        }
        roots = Set.of();
        assertIds(ok(list()));
        assertIds(ok(list().param("query", "同名")));
        assertIds(ok(batch(body(first, second))));
        error(detail(first), 404, "NOT_FOUND");
    }

    @Test
    void cursorBindsAllFiltersVisibleBranchesRoleContextAndExpiry() throws Exception {
        var page = ok(search());
        UUID[] expected = orderedStores();
        assertIds(page, expected[0]);
        String token = page.get("next_cursor").asText();
        var last = ok(search().param("cursor", token));
        assertIds(last, expected[1]);
        assertThat(last.has("next_cursor")).isFalse();
        assertThat(last.at("/items/0/store_code")).isNotEqualTo(page.at("/items/0/store_code"));
        stale(list().param("limit", "1").param("query", "E-"), token);
        stale(list().param("limit", "2").param("query", "同名"), token);
        stale(search().param("kind", "STORE"), token);
        stale(search().param("status", "ACTIVE"), token);
        stale(search().param("parent_id", area.toString()), token);
        stale(search(), (token.startsWith("A") ? "B" : "A") + token.substring(1));
        UUID original = role;
        role = UUID.randomUUID();
        stale(search(), token);
        role = original;
        UUID oldSession = session;
        session = UUID.randomUUID();
        stale(search(), token);
        session = oldSession;
        authzVersion++;
        stale(search(), token);
        authzVersion--;
        roots = Set.of(east, west);
        stale(search(), token);
        roots = Set.of(east);
        version = "3";
        stale(search(), token);
        version = "1";
        clock.advance(Duration.ofMinutes(5));
        stale(search(), token);
    }

    @Test
    void eachVersionInvalidatesTheCursorAndLatestVersionsAreReturned() throws Exception {
        for (String column : List.of("org_authz_version", "org_directory_version", "policy_revision")) {
            String token = ok(search()).get("next_cursor").asText();
            jdbc.update("UPDATE iam_org_state SET " + column + "=2 WHERE tenant_id=?", tenant);
            stale(search(), token);
        }
        for (var request : List.of(list(), batch(body(first)))) {
            var page = response(request, 2);
            assertThat(page.get("org_authz_version").asLong()).isEqualTo(2);
            assertThat(page.get("org_directory_version").asLong()).isEqualTo(2);
        }
        response(detail(area), 2);
    }

    @Test
    void rejectsAmbiguousInputsAndEnforcesBatchBounds() throws Exception {
        for (String[] pair : List.of(new String[]{"limit", "101"}, new String[]{"limit", "0"},
                new String[]{"query", "  "}, new String[]{"query", "\u00a0"},
                new String[]{"query", "x".repeat(101)}, new String[]{"kind", "shop"},
                new String[]{"status", "UNKNOWN"}, new String[]{"parent_id", "1-2-3-4-5"},
                new String[]{"root", hq.toString()}, new String[]{"cursor", ""})) {
            error(list().param(pair[0], pair[1]), 400, "INVALID_REQUEST");
        }
        error(list().param("kind", "STORE", "HQ"), 400, "INVALID_REQUEST");
        error(detail(area).param("query", "x"), 400, "INVALID_REQUEST");
        String valid = body(first);
        for (String input : List.of("{}", body(), body(first, first), valid + "{}", valid.replace("}", ",\"x\":1}"),
                valid.replace("}", "," + valid.substring(1)), "{\"node_ids\":[null]}",
                "{\"node_ids\":[\"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA\"]}")) {
            error(batch(input), 400, "INVALID_REQUEST");
        }
        UUID[] ids = Stream.generate(UUID::randomUUID).limit(201).toArray(UUID[]::new);
        ids[199] = first;
        assertIds(ok(batch(body(Arrays.copyOf(ids, 200)))), first);
        error(batch(body(ids)), 400, "INVALID_REQUEST");
    }

    private UUID tenant() {
        String code = "t" + UUID.randomUUID().toString().substring(0, 8);
        UUID id = jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code, tenant_name) VALUES (?, ?) RETURNING tenant_id",
                UUID.class, code, code);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", id);
        return id;
    }

    private UUID node(UUID owner, UUID parent, String kind, String name) {
        return jdbc.queryForObject("""
                INSERT INTO iam_org_node(tenant_id, parent_id, kind, name) VALUES (?, ?, ?, ?) RETURNING id
                """, UUID.class, owner, parent, kind, name);
    }

    private UUID store(UUID owner, UUID parent, String code) {
        UUID id = node(owner, parent, "STORE", "同名门店");
        jdbc.update("INSERT INTO iam_store(tenant_id, store_id, store_code, lifecycle_stage) VALUES (?,?,?,'PREPARING')",
                owner, id, code);
        return id;
    }

    private UUID[] orderedStores() {
        return Stream.of(first, second).sorted(java.util.Comparator.comparing(UUID::toString)).toArray(UUID[]::new);
    }

    private MockHttpServletRequestBuilder list() {
        return get(url).cookie(WORKSPACE).header(CONTEXT, version);
    }

    private MockHttpServletRequestBuilder search() {
        return list().param("query", "同名").param("limit", "1");
    }

    private MockHttpServletRequestBuilder detail(UUID id) {
        return get(url + "/" + id).cookie(WORKSPACE).header(CONTEXT, version);
    }

    private String body(UUID... ids) throws Exception {
        return JSON.writeValueAsString(Map.of("node_ids", ids));
    }

    private MockHttpServletRequestBuilder batchRequest(String body) {
        return post(url + "/batch").cookie(WORKSPACE).header(CONTEXT, version).contentType("application/json").content(body);
    }

    private MockHttpServletRequestBuilder batch(String body) {
        return batchRequest(body).header("X-CSRF-Token", "csrf");
    }

    private void stale(MockHttpServletRequestBuilder request, String cursor) throws Exception {
        error(request.param("cursor", cursor), 409, "CURSOR_STALE");
    }

    private void error(MockHttpServletRequestBuilder request, int expected, String code) throws Exception {
        var response = mvc.perform(request).andExpect(status().is(expected)).andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse();
        assertThat(JSON.readTree(response.getContentAsByteArray()).path("code").asText()).isEqualTo(code);
    }

    private JsonNode ok(MockHttpServletRequestBuilder request) throws Exception {
        return response(request, 1);
    }

    private JsonNode response(MockHttpServletRequestBuilder request, int policy) throws Exception {
        var response = mvc.perform(request).andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Policy-Revision", Integer.toString(policy))).andReturn().getResponse();
        return JSON.readTree(response.getContentAsByteArray());
    }

    private void assertIds(JsonNode page, UUID... ids) {
        assertThat(page.get("items")).extracting(item -> UUID.fromString(item.path("id").asText())).containsExactly(ids);
        assertThat(page.get("org_authz_version").asLong()).isOne();
        assertThat(page.get("org_directory_version").asLong()).isOne();
    }
}
