package com.iam.admin.org;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Actor;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.org.command.NodeChange;
import com.iam.org.command.NodeCommandService;
import com.iam.org.command.NodeCommandService.Workspace;
import com.iam.org.query.NodeQueryService;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.accept.ContentNegotiationManager;

import static com.iam.org.affiliation.GrantScope.IAM;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class NodeWriteIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired ApplicationContext context;
    @Autowired NodeCommandService commands;
    @Autowired CommandAudit audit;
    @Autowired NodeQueryService reads;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String KEY = "Idempotency-Key";
    private static final String POLICY = "X-Policy-Revision";
    private static final String EXPECTED = "X-Expected-Revision";
    private static final String CONTEXT = "X-Context-Version";
    private UUID tenant, hq, east, west;
    private Actor actor;
    private String url;
    private MockMvc mvc;
    private Set<UUID> roots;
    private Set<String> permissions = Set.of("org.create", "org.update", "org.move", "org.status");

    @BeforeEach
    void setup() throws Exception {
        String code = "t" + UUID.randomUUID().toString().substring(0, 8);
        tenant = jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?,?) RETURNING tenant_id",
                UUID.class, code, code);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", tenant);
        hq = jdbc.queryForObject("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','HQ') RETURNING id",
                UUID.class, tenant);
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account(username,display_name,password_hash,account_type)
                VALUES (?,?,'unused','TENANT_ADMIN') RETURNING account_id
                """, UUID.class, code, code);
        UUID membership = jdbc.queryForObject("""
                INSERT INTO iam_account_tenant(tenant_id,account_id,iam_role) VALUES (?,?,'TENANT_ADMIN') RETURNING id
                """, UUID.class, tenant, account);
        actor = new Actor(account, membership, tenant);
        roots = Set.of(hq);
        url = "/api/v2/tenants/" + tenant + "/nodes";
        NodeWriteController.Access gate = (http, version, csrf) -> {
            if (!"https://iam.test".equals(http.getHeader("Origin")) || !"test-csrf".equals(csrf)) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
            return workspace();
        };
        mvc = MockMvcBuilders.standaloneSetup(new NodeWriteController(gate, commands, audit,
                        new ContentNegotiationManager())).setControllerAdvice(new GlobalExceptionHandler()).build();
        east = create(region("East", hq));
        west = create(region("West", hq));
        assertThat(versions()).containsExactly(3L, 3L, 3L);
    }

    private Workspace workspace() {
        return new Workspace(actor, "1", action -> {
            assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isTrue();
            if (!permissions.contains(action)) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            return roots;
        });
    }

    @Test
    void createReplaysCanonicalRequestBeforeRecheckingOriginalPolicyButNeverSkipsAuthorization() throws Exception {
        UUID key = UUID.randomUUID();
        String body = store("  HZ01  ", east);
        var response = success(createRequest(body, key).header(POLICY, "3"), 4);
        UUID id = UUID.fromString(response.get("resource_id").asText());
        assertThat(response.path("revision").asLong()).isOne();
        assertThat(read(id).store().storeCode()).isEqualTo("HZ01");
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary @> '{"affected_members":0,"affected_stores":1,"affected_domains":0,
                       "requires_relogin":false}'::jsonb AND affected_summary->'affected_targets'='[]'::jsonb
                FROM iam_audit_log WHERE target=? AND action='org.create' AND result='SUCCESS'
                """, Boolean.class, id.toString())).isTrue();
        success(edit(id, 1, "{\"name\":\"new\"}"), 4);
        String reordered = """
                {"parent_id":"%s","store_code":"HZ01","lifecycle_stage":"PREPARING","name":"Shop","kind":"STORE"}
                """.formatted(east);
        assertThat(success(createRequest(reordered, key).header(POLICY, "3"), 4)).isEqualTo(response);
        assertThat(versions()).containsExactly(4L, 5L, 4L);
        assertThat(rowCount("iam_store")).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE target=? AND affected_summary->>'replay'='true'
                """, Integer.class, id.toString())).isOne();
        error(createRequest(body, key).header(POLICY, "4"), 409, "REQUEST_CONFLICT");
        error(createRequest(store("new", east), key).header(POLICY, "3"), 409, "REQUEST_CONFLICT");
        error(createRequest(store("other", east), UUID.randomUUID()).header(POLICY, "3"), 409, "VERSION_CONFLICT");
        error(createRequest(store("hz01", west), UUID.randomUUID()), 409, "REQUEST_CONFLICT");
        assertThat(rowCount("iam_org_node")).isEqualTo(4);
        assertThat(versions()).containsExactly(4L, 5L, 4L);
        roots = Set.of(west);
        error(createRequest(body, key).header(POLICY, "3"), 404, "NOT_FOUND");
        permissions = Set.of("org.read");
        error(createRequest(body, key).header(POLICY, "3"), 403, "ACCESS_DENIED");
    }

    @Test
    void inheritedGrantsAreAuditedInBoundedPagesOncePerRequest() throws Exception {
        UUID role = jdbc.queryForObject("""
                INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,'Regional','CUSTOM') RETURNING id
                """, UUID.class, tenant);
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,'ORG_SUBTREE')",
                tenant, role, IAM);
        List<UUID> members = jdbc.queryForList("""
                WITH people AS (
                    INSERT INTO iam_account(phone,display_name,account_type)
                    SELECT '185'||lpad(i::text,8,'0'),'Manager','PERSONAL' FROM generate_series(1,201) i
                    RETURNING account_id
                ), members AS (
                    INSERT INTO iam_account_tenant(tenant_id,account_id) SELECT ?,account_id FROM people
                    RETURNING tenant_id,id
                ), links AS (
                    INSERT INTO iam_member_node SELECT tenant_id,id,?,'MANAGE' FROM members
                )
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id)
                SELECT tenant_id,id,?,? FROM members RETURNING membership_id
                """, UUID.class, tenant, east, role, IAM);
        UUID key = UUID.randomUUID();
        String body = store("inherited", east);
        var response = success(createRequest(body, key), 4);
        String shop = response.get("resource_id").asText();
        assertThat(success(createRequest(body, key), 4)).isEqualTo(response);
        String requestId = jdbc.queryForObject("""
                SELECT request_id FROM iam_audit_log WHERE target=? AND action='org.create' AND result='SUCCESS'
                  AND affected_summary->>'request_key'=? AND affected_summary @>
                      '{"affected_members":201,"affected_domains":201,"requires_relogin":true}'::jsonb
                """, String.class, shop, key.toString());
        assertThat(jdbc.queryForList("""
                SELECT jsonb_array_length(affected_summary->'affected_targets') FROM iam_audit_log
                WHERE target=? AND affected_summary->>'request_key'=? AND affected_summary->'affected_targets' IS NOT NULL
                ORDER BY (affected_summary->>'target_offset')::int
                """, Integer.class, shop, key.toString())).containsExactly(200, 1);
        assertThat(jdbc.queryForList("""
                SELECT (entry->>'membership_id')::uuid FROM iam_audit_log a,
                    jsonb_array_elements(a.affected_summary->'affected_targets') entry
                WHERE a.request_id=? AND a.target=? AND entry->>'product_id'=?
                """, UUID.class, requestId, shop, IAM.toString())).containsExactlyInAnyOrderElementsOf(members);
    }

    @Test
    void profileMergesOmissionsAndNullsWithoutChangingBusinessOrAuthorizationState() throws Exception {
        UUID id = create(store("A", east));
        success(edit(id, 1, """
                {"planned_opening_date":"2028-02-29","address":"13800000000","store_code":"B","name":"Shop2"}
                """), 4);
        success(edit(id, 2, """
                {"lifecycle_stage":"RAMP_UP","actual_opening_date":"2027-02-13","address":null}
                """), 4);
        var changed = read(id);
        assertThat(changed.name()).isEqualTo("Shop2");
        assertThat(changed.store().storeCode()).isEqualTo("B");
        assertThat(changed.store().plannedOpeningDate()).isEqualTo("2028-02-29");
        assertThat(changed.store().actualOpeningDate()).isEqualTo("2027-02-13");
        assertThat(changed.store().address()).isNull();
        assertThat(changed.directoryVersion()).isEqualTo(6);
        success(edit(id, 3, """
                {"planned_opening_date":null,"actual_opening_date":null,"lifecycle_stage":"REGULAR"}
                """), 4);
        assertThat(read(id).store()).isEqualTo(new NodeQueryService.Store("B", null, "REGULAR", null, null));
        assertThat(versions()).containsExactly(4L, 7L, 4L);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_org_node WHERE tenant_id=? AND directory_version>4
                """, Integer.class, tenant)).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE target=? AND actor_id=? AND membership_id=?
                 AND product_id='00000000-0000-0000-0000-000000000001' AND result='SUCCESS'
                 AND before_version=2 AND after_version=3 AND before_state->>'lifecycle_stage'='PREPARING'
                 AND after_state->>'lifecycle_stage'='RAMP_UP' AND affected_summary->>'org_directory_version'='6'
                """, Integer.class, id.toString(), actor.accountId(), actor.membershipId())).isOne();
        assertThat(jdbc.queryForList("SELECT a::text FROM iam_audit_log a WHERE tenant_id=?", String.class, tenant))
                .noneMatch(s -> s.contains("13800000000") || s.contains("test-csrf"));
        for (String table : List.of("iam_auth_state_guard", "iam_auth_state_outbox")) {
            assertThat(jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE state_key LIKE ?",
                    Integer.class, "%" + tenant + "%")).isZero();
        }
    }

    @Test
    void auditRetainsOrganizationFieldsWithoutCopyingRequestSecrets() throws Exception {
        String name = "北区·一号门店";
        String code = "HZ20260001";
        UUID id = create(store(code, east).replace("Shop", name));
        success(edit(id, 1, """
                {"name":"南区三店","store_code":"三店20260002","address":"13800000000"}
                """).header("Authorization", "Bearer synthetic-credential"), 4);
        var rows = jdbc.queryForList("""
                SELECT to_jsonb(a)::text FROM iam_audit_log a WHERE tenant_id=? AND target=? ORDER BY after_version
                """, String.class, tenant, id.toString());
        assertThat(rows).hasSize(2).noneMatch(row -> row.contains("13800000000")
                || row.contains("test-csrf") || row.contains("synthetic-credential"));
        var created = JSON.readTree(rows.get(0)).path("after_state");
        assertThat(created.path("name").asText()).isEqualTo(name);
        assertThat(created.path("store_code").asText()).isEqualTo(code);
        var updated = JSON.readTree(rows.get(1));
        assertThat(updated.path("before_state")).isEqualTo(created);
        assertThat(updated.at("/after_state/name").asText()).isEqualTo("南区三店");
        assertThat(updated.at("/after_state/store_code").asText()).isEqualTo("三店20260002");
        assertThat(updated.at("/after_state/address").asText()).isEqualTo("[REDACTED]");
    }

    @Test
    void validatesStoreFieldsCalendarAndIndependentActions() throws Exception {
        for (String body : List.of(store("A", east).replace(",\"lifecycle_stage\":\"PREPARING\"", ""),
                store("A", east).replace("PREPARING", "INVALID"), store(" ", east),
                region("bad", east).replace("REGION", "HQ"), region("bad", east).replace("}", ",\"address\":null}"),
                region("bad", east) + "{}", region("bad", east).replace("}", ",\"name\":\"dup\"}"))) {
            error(createRequest(body, UUID.randomUUID()), 400, "INVALID_REQUEST");
        }
        UUID id = create(store("A", east));
        for (String key : List.of("address", "store_code", "lifecycle_stage", "planned_opening_date", "actual_opening_date")) {
            error(edit(east, 1, "{\"" + key + "\":null}"), 400, "INVALID_REQUEST");
        }
        for (String change : List.of("{}", "{\"kind\":\"STORE\"}", "{\"name\":1}", "{\"lifecycle_stage\":null}",
                "{\"address\":\" \"}", "{\"store_code\":null}", "{\"planned_opening_date\":\"2027-02-29\"}",
                "{\"actual_opening_date\":\"0000-01-01\"}", "{\"actual_opening_date\":\"2027-03-01T00:00:00Z\"}",
                "{\"name\":\"X\",\"status\":\"DISABLED\"}", move(west).replace("}", ",\"status\":\"ACTIVE\"}"),
                "{\"other\":true}", "{\"name\":\"X\",\"name\":\"Y\"}")) {
            error(edit(id, 1, change), 400, "INVALID_REQUEST");
        }
        assertThat(versions()).containsExactly(4L, 4L, 4L);
    }

    @Test
    void structureValidatesOldAndNewParentsCyclesLeafTenantAndTerminalStatus() throws Exception {
        UUID store = create(store("S", east));
        UUID child = create(region("Child", east));
        error(edit(east, 1, move(child)), 400, "INVALID_REQUEST");
        error(edit(child, 1, move(store)), 400, "INVALID_REQUEST");
        error(createRequest(region("Bad", store), UUID.randomUUID()), 400, "INVALID_REQUEST");
        error(edit(hq, 1, move(west)), 400, "INVALID_REQUEST");
        error(edit(hq, 1, statusBody("DISABLED")), 400, "INVALID_REQUEST");
        UUID other = jdbc.queryForObject("""
                WITH t AS (INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?,'other') RETURNING tenant_id),
                s AS (INSERT INTO iam_org_state(tenant_id) SELECT tenant_id FROM t RETURNING tenant_id)
                INSERT INTO iam_org_node(tenant_id,kind,name) SELECT tenant_id,'HQ','Other' FROM s RETURNING id
                """, UUID.class, "t" + UUID.randomUUID().toString().substring(0, 8));
        error(edit(child, 1, move(other)), 404, "NOT_FOUND");
        roots = Set.of(store, west);
        error(edit(store, 1, move(west)), 404, "NOT_FOUND");
        roots = Set.of(east);
        error(edit(store, 1, move(west)), 404, "NOT_FOUND");
        roots = Set.of(east, west);
        success(edit(store, 1, move(west)).header(POLICY, "5"), 6);
        assertThat(read(store).parentId()).isEqualTo(west);
        assertThat(read(store).store().storeCode()).isEqualTo("S");
        success(edit(store, 2, statusBody("DISABLED")), 7);
        success(edit(west, 1, statusBody("DISABLED")), 8);
        error(edit(child, 1, move(west)), 400, "INVALID_REQUEST");
        error(createRequest(region("Bad", west), UUID.randomUUID()), 400, "INVALID_REQUEST");
        success(edit(west, 2, statusBody("ACTIVE")), 9);
        assertThat(read(store).effectiveStatus()).isEqualTo("DISABLED");
        assertThat(read(store).revision()).isEqualTo(3);
        success(edit(store, 3, statusBody("ARCHIVED")), 10);
        error(edit(store, 4, statusBody("ACTIVE")), 400, "INVALID_REQUEST");
        error(edit(store, 4, "{\"address\":null}"), 400, "INVALID_REQUEST");
        assertThat(versions()).containsExactly(10L, 10L, 10L);
    }

    @Test
    void previewIsReadOnlyChecksPlannedActionAndExcludesOverlappingAndRemovedManagers() throws Exception {
        UUID shop = create(store("preview", east));
        UUID one = manager("one", east);
        UUID both = manager("both", east);
        jdbc.update("INSERT INTO iam_member_node VALUES (?,?,?,'MANAGE')", tenant, both, west);
        UUID removed = manager("removed", east);
        jdbc.update("UPDATE iam_account_tenant SET status='REMOVED', removed_at=now() WHERE id=?", removed);
        int count = rowCount("iam_audit_log");
        var change = NodeChange.edit(JSON.readTree(move(west)));
        var preview = commands.preview(workspace(), shop, change);
        assertThat(preview.policyRevision()).isEqualTo(4);
        assertThat(preview.affectedStores()).isOne();
        assertThat(preview.affectedMembers()).isOne();
        assertThat(preview.requiresRelogin()).isFalse();
        assertThat(preview.affectedSamples()).extracting(sample -> sample.membershipId()).containsExactly(one);
        assertThat(rowCount("iam_audit_log")).isEqualTo(count);
        assertThat(versions()).containsExactly(4L, 4L, 4L);
        permissions = Set.of("org.read");
        assertThatThrownBy(() -> commands.preview(workspace(), shop, change)).isInstanceOf(BusinessException.class);
        permissions = Set.of("org.status", "org.move");
        success(edit(east, 1, statusBody("DISABLED")), 5);
        error(edit(shop, 1, move(west)).header(POLICY, "4"), 409, "VERSION_CONFLICT");
        assertThat(read(shop).parentId()).isEqualTo(east);
    }

    @Test
    void unchangedStructureStillChecksRevisionButDoesNotInvalidateOtherPreviews() throws Exception {
        UUID shop = create(store("same", east));
        for (String body : List.of(move(east), statusBody("ACTIVE"))) {
            var preview = commands.preview(workspace(), shop, NodeChange.edit(JSON.readTree(body)));
            assertThat(preview.affectedStores()).isZero();
            assertThat(preview.requiresRelogin()).isFalse();
            assertThat(success(edit(shop, 1, body), 4).path("revision").asLong()).isOne();
            error(edit(shop, 2, body), 409, "VERSION_CONFLICT");
        }
        assertThat(versions()).containsExactly(4L, 4L, 4L);
    }

    @Test
    void createRechecksParentAfterWaitingForStructureLock() throws Exception {
        UUID key = UUID.randomUUID();
        try (var pool = Executors.newSingleThreadExecutor();
             var blocker = jdbc.getDataSource().getConnection()) {
            blocker.setAutoCommit(false);
            try (var lock = blocker.prepareStatement(
                    "SELECT pg_backend_pid() FROM iam_org_state WHERE tenant_id=? FOR UPDATE")) {
                lock.setObject(1, tenant);
                var row = lock.executeQuery();
                row.next();
                int pid = row.getInt(1);
                var pending = pool.submit(() -> {
                    error(createRequest(store("waiting", east), key), 400, "INVALID_REQUEST");
                    return null;
                });
                try {
                    awaitBlockedBy(pid);
                    try (var disable = blocker.prepareStatement("""
                            UPDATE iam_org_node SET status='DISABLED', revision=revision+1, directory_version=4
                            WHERE id=?
                            """);
                         var bump = blocker.prepareStatement("""
                            UPDATE iam_org_state SET org_authz_version=4, org_directory_version=4, policy_revision=4
                            WHERE tenant_id=?
                            """)) {
                        disable.setObject(1, east);
                        disable.executeUpdate();
                        bump.setObject(1, tenant);
                        bump.executeUpdate();
                    }
                    blocker.commit();
                } finally {
                    blocker.rollback();
                }
                pending.get(10, TimeUnit.SECONDS);
            }
        }
        assertThat(rowCount("iam_store")).isZero();
        assertThat(versions()).containsExactly(4L, 4L, 4L);
        success(createRequest(store("waiting", west), key), 5);
    }

    private void awaitBlockedBy(int pid) {
        org.awaitility.Awaitility.await().atMost(10, TimeUnit.SECONDS).until(() ->
                jdbc.queryForObject("SELECT count(*) FROM pg_stat_activity WHERE ?=ANY(pg_blocking_pids(pid))",
                        Integer.class, pid) > 0);
    }

    @Test
    void otherProfileCommitsWhileOneObjectWaitsAndOnlyOneSameRevisionWins() throws Exception {
        UUID a = create(store("A", east));
        UUID b = create(store("B", east));
        try (var pool = Executors.newFixedThreadPool(3);
             var blocker = jdbc.getDataSource().getConnection()) {
            blocker.setAutoCommit(false);
            try (var lock = blocker.prepareStatement("SELECT pg_backend_pid() FROM iam_org_node WHERE id=? FOR UPDATE")) {
                lock.setObject(1, a);
                var row = lock.executeQuery();
                row.next();
                int pid = row.getInt(1);
                var first = pool.submit(() -> mvc.perform(edit(a, 1, "{\"name\":\"first\"}")).andReturn().getResponse().getStatus());
                var second = pool.submit(() -> mvc.perform(edit(a, 1, "{\"name\":\"second\"}")).andReturn().getResponse().getStatus());
                try {
                    awaitBlockedBy(pid);
                    var other = pool.submit(() -> success(edit(b, 1, "{\"name\":\"other\"}"), 5));
                    assertThat(other.get(10, TimeUnit.SECONDS).path("revision").asLong()).isEqualTo(2);
                    // 未携带预览基线的资料写不得因同期独立策略修改被拒绝。
                    var policy = pool.submit(() -> jdbc.update(
                            "UPDATE iam_org_state SET policy_revision=policy_revision+1 WHERE tenant_id=?", tenant));
                    assertThat(policy.get(10, TimeUnit.SECONDS)).isOne();
                } finally {
                    blocker.rollback();
                }
                assertThat(List.of(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS)))
                        .containsExactlyInAnyOrder(200, 409);
            }
        }
        assertThat(versions()).containsExactly(5L, 7L, 6L);
        assertThat(read(a).revision()).isEqualTo(2);
        assertThat(read(b).name()).isEqualTo("other");
    }

    @Test
    void registeredAndRejectsBadHeadersAndStaleIdentities() throws Exception {
        assertThat(context.getBeansOfType(NodeWriteController.class)).hasSize(1);
        assertThat(context.getBeansOfType(NodeWriteController.Access.class)).hasSize(1);
        String body = region("bad", hq);
        error(auth(post(url)).content(body), 400, "INVALID_REQUEST");
        error(auth(patch(url + "/" + east)).content(statusBody("DISABLED")), 400, "INVALID_REQUEST");
        error(createRequest(body, UUID.randomUUID()).header(CONTEXT, "2"), 400, "INVALID_REQUEST");
        error(createRequest(body, UUID.randomUUID()).header(POLICY, "9007199254740992"), 400, "INVALID_REQUEST");
        error(edit(east, 1, statusBody("DISABLED")).header(EXPECTED, "1"), 400, "INVALID_REQUEST");
        error(patch(url + "/" + east).header(CONTEXT, "2").header("X-CSRF-Token", "test-csrf")
                .header("Origin", "https://iam.test").contentType("application/json").content("{}"),
                409, "ROLE_CONTEXT_CHANGED");
        error(post(url).contentType("application/json").header(CONTEXT, "1").header("X-CSRF-Token", "bad")
                .content(body), 403, "ACCESS_DENIED");
        error(auth(post(url.replace(tenant.toString(), UUID.randomUUID().toString()))).content(body),
                403, "ACCESS_DENIED");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?", actor.membershipId());
        error(createRequest(body, UUID.randomUUID()), 403, "ACCESS_DENIED");
    }

    @Test
    void auditFailureRollsBackStructureAndReceiptAndIndependentFailureIsTraceable() throws Exception {
        UUID key = UUID.randomUUID();
        String body = store("retry", east);
        jdbc.execute("ALTER TABLE iam_audit_log ADD CONSTRAINT reject_success CHECK (result <> 'SUCCESS') NOT VALID");
        try {
            error(createRequest(body, key), 500, "INTERNAL_ERROR");
            assertThat(rowCount("iam_store")).isZero();
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_command_result WHERE request_key=?",
                    Integer.class, key)).isZero();
            assertThat(rowCount("iam_org_node")).isEqualTo(3);
            assertThat(versions()).containsExactly(3L, 3L, 3L);
        } finally {
            jdbc.execute("ALTER TABLE iam_audit_log DROP CONSTRAINT reject_success");
        }
        success(createRequest(body, key), 4);
        assertThat(rowCount("iam_store")).isOne();
    }

    @Test
    void swappingOccupiedCodesRejectsBothBeforeWaitingForStoreRowLocks() throws Exception {
        UUID a = create(store("A", east));
        UUID b = create(store("B", west));
        try (var pool = Executors.newFixedThreadPool(2);
             var blocker = jdbc.getDataSource().getConnection()) {
            blocker.setAutoCommit(false);
            // 固定两条旧记录，验证冲突不需要更新或等待对方的门店行。
            try (var lock = blocker.prepareStatement("SELECT store_id FROM iam_store WHERE tenant_id=? FOR UPDATE")) {
                lock.setObject(1, tenant);
                try (var rows = lock.executeQuery()) {
                    assertThat(rows.next()).isTrue();
                    assertThat(rows.next()).isTrue();
                }
                var first = pool.submit(() -> {
                    error(edit(a, 1, "{\"store_code\":\" b \"}"), 409, "REQUEST_CONFLICT");
                    return null;
                });
                var second = pool.submit(() -> {
                    error(edit(b, 1, "{\"store_code\":\"a\"}"), 409, "REQUEST_CONFLICT");
                    return null;
                });
                first.get(10, TimeUnit.SECONDS);
                second.get(10, TimeUnit.SECONDS);
            } finally {
                blocker.rollback();
            }
        }
        assertThat(versions()).containsExactly(5L, 5L, 5L);
        assertThat(read(a).store().storeCode()).isEqualTo("A");
        assertThat(read(b).store().storeCode()).isEqualTo("B");
        success(edit(a, 1, "{\"store_code\":\"a\"}"), 5);
        assertThat(read(a).store().storeCode()).isEqualTo("a");
    }

    @Test
    void movingFromDisabledBranchRestoresDirectScopeInPreviewAndAudit() throws Exception {
        UUID shop = create(store("direct", east));
        UUID direct = manager("direct", shop);
        UUID owner = manager("owner", shop);
        jdbc.update("UPDATE iam_member_node SET relation='BELONG' WHERE membership_id=?", owner);
        UUID both = manager("both", east);
        jdbc.update("INSERT INTO iam_member_node VALUES (?,?,?,'MANAGE')", tenant, both, west);
        success(edit(east, 1, statusBody("DISABLED")), 5);
        assertThat(read(shop).effectiveStatus()).isEqualTo("DISABLED");
        var impact = commands.preview(workspace(), shop, NodeChange.edit(JSON.readTree(move(west))));
        assertThat(impact.affectedMembers()).isEqualTo(3);
        assertThat(impact.affectedStores()).isOne();
        assertThat(impact.requiresRelogin()).isFalse();
        assertThat(impact.affectedSamples()).extracting(sample -> sample.membershipId())
                .containsExactlyInAnyOrder(direct, owner, both);
        success(edit(shop, 1, move(west)).header(POLICY, "5"), 6);
        assertThat(read(shop).effectiveStatus()).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary->>'affected_members' FROM iam_audit_log
                WHERE target=? AND action='org.move' AND result='SUCCESS'
                """, String.class, shop.toString())).isEqualTo("3");
    }

    @Test
    void restoringAncestorExcludesIndependentlyDisabledStoresAndTheirMembers() throws Exception {
        UUID child = create(region("Child", east));
        UUID shop = create(store("inactive", child));
        manager("direct", shop);
        success(edit(shop, 1, statusBody("DISABLED")), 6);
        success(edit(east, 1, statusBody("DISABLED")), 7);
        var impact = commands.preview(workspace(), east, NodeChange.edit(JSON.readTree(statusBody("ACTIVE"))));
        assertThat(impact.affectedMembers()).isZero();
        assertThat(impact.affectedStores()).isZero();
        assertThat(impact.affectedSamples()).isEmpty();
        assertThat(impact.requiresRelogin()).isFalse();
        success(edit(east, 2, statusBody("ACTIVE")), 8);
        assertThat(read(shop).effectiveStatus()).isEqualTo("DISABLED");
        var archive = commands.preview(workspace(), east, NodeChange.edit(JSON.readTree(statusBody("ARCHIVED"))));
        assertThat(archive.affectedMembers()).isOne();
        assertThat(archive.affectedStores()).isOne();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void nodeWriteAndAuditOutageKeepTheSameServerRequestId(CapturedOutput output) throws Exception {
        UUID requestId = UUID.fromString("28051de4-33dd-42d1-831d-a46070809469");
        String clientId = "00000000-0000-4000-8000-a13812345678";
        jdbc.execute("ALTER TABLE iam_audit_log ADD CONSTRAINT reject_node_audits CHECK (false) NOT VALID");
        try {
            var response = mvc.perform(edit(east, 1, "{\"name\":\"PrivateName\"}")
                            .requestAttr(GlobalExceptionHandler.class.getName() + ".requestId", requestId)
                            .header("X-Request-Id", clientId))
                    .andExpect(status().isInternalServerError())
                    .andExpect(header().string("Cache-Control", "no-store")).andReturn().getResponse();
            var failure = JSON.readTree(response.getContentAsByteArray());
            assertThat(failure.path("code").asText()).isEqualTo("INTERNAL_ERROR");
            assertThat(failure.path("request_id").asText()).isEqualTo(requestId.toString());
            assertThat(output.getAll())
                    .contains("Node command audit unavailable for request " + requestId + " action=org.update reason=INTERNAL_ERROR",
                            "Node command failed for request " + requestId)
                    .doesNotContain(clientId, "13812345678", "PrivateName", "test-csrf", "reject_node_audits");
            assertThat(read(east).name()).isEqualTo("East");
            assertThat(versions()).containsExactly(3L, 3L, 3L);
        } finally {
            jdbc.execute("ALTER TABLE iam_audit_log DROP CONSTRAINT reject_node_audits");
        }
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void auditOutagePreservesRequestAndReasonWithoutRequestContents(CapturedOutput output) throws Exception {
        jdbc.execute("ALTER TABLE iam_audit_log ADD CONSTRAINT reject_failure CHECK (result <> 'FAILURE') NOT VALID");
        try {
            var response = mvc.perform(edit(east, 2, "{\"name\":\"PrivateName\"}"))
                    .andExpect(status().isConflict()).andReturn().getResponse();
            var failure = JSON.readTree(response.getContentAsByteArray());
            assertThat(failure.path("code").asText()).isEqualTo("VERSION_CONFLICT");
            assertThat(output.getAll()).contains("request " + failure.get("request_id").asText()
                    + " action=org.update reason=VERSION_CONFLICT")
                    .doesNotContain("PrivateName", "test-csrf", "reject_failure");
        } finally {
            jdbc.execute("ALTER TABLE iam_audit_log DROP CONSTRAINT reject_failure");
        }
    }

    private UUID manager(String name, UUID root) {
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                VALUES (?, 'unused', ?, 'PERSONAL') RETURNING account_id
                """, UUID.class, String.valueOf(java.util.concurrent.ThreadLocalRandom.current()
                .nextLong(13000000000L, 14000000000L)), name);
        UUID id = jdbc.queryForObject("INSERT INTO iam_account_tenant(tenant_id,account_id) VALUES (?,?) RETURNING id",
                UUID.class, tenant, account);
        jdbc.update("INSERT INTO iam_member_node VALUES (?,?,?,'MANAGE')", tenant, id, root);
        return id;
    }

    private NodeQueryService.Node read(UUID id) {
        return reads.get(() -> new NodeQueryService.Scope(tenant, actor.accountId(), actor.membershipId(),
                UUID.randomUUID(), null, "1", 1, Set.of(hq)), id).body();
    }

    private List<Long> versions() {
        return jdbc.queryForObject("""
                SELECT org_authz_version, org_directory_version, policy_revision FROM iam_org_state WHERE tenant_id=?
                """, (rs, i) -> List.of(rs.getLong(1), rs.getLong(2), rs.getLong(3)), tenant);
    }

    private int rowCount(String table) {
        return jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE tenant_id=?", Integer.class, tenant);
    }

    private String region(String name, UUID parent) {
        return "{\"kind\":\"REGION\",\"name\":\"" + name + "\",\"parent_id\":\"" + parent + "\"}";
    }

    private String store(String code, UUID parent) {
        return "{\"kind\":\"STORE\",\"name\":\"Shop\",\"store_code\":\"" + code
                + "\",\"lifecycle_stage\":\"PREPARING\",\"parent_id\":\"" + parent + "\"}";
    }

    private String move(UUID parent) { return "{\"parent_id\":\"" + parent + "\"}"; }
    private String statusBody(String value) { return "{\"status\":\"" + value + "\"}"; }

    private MockHttpServletRequestBuilder auth(MockHttpServletRequestBuilder request) {
        return request.contentType("application/json").header(CONTEXT, "1")
                .header("X-CSRF-Token", "test-csrf").header("Origin", "https://iam.test");
    }

    private MockHttpServletRequestBuilder createRequest(String body, UUID key) {
        return auth(post(url)).header(KEY, key).content(body);
    }

    private MockHttpServletRequestBuilder edit(UUID id, int revision, String body) {
        return auth(patch(url + "/" + id)).header(EXPECTED, revision).content(body);
    }

    private UUID create(String body) throws Exception {
        return UUID.fromString(success(createRequest(body, UUID.randomUUID()), versions().getLast() + 1)
                .get("resource_id").asText());
    }

    private JsonNode success(MockHttpServletRequestBuilder request, long policy) throws Exception {
        var result = mvc.perform(request).andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string(POLICY, Long.toString(policy))).andReturn();
        return JSON.readTree(result.getResponse().getContentAsByteArray());
    }

    private void error(MockHttpServletRequestBuilder request, int expected, String code) throws Exception {
        var result = mvc.perform(request).andExpect(status().is(expected)).andReturn();
        var error = JSON.readTree(result.getResponse().getContentAsByteArray());
        assertThat(error.path("code").asText()).isEqualTo(code);
        assertThat(jdbc.queryForObject("""
                SELECT summary FROM iam_audit_log WHERE request_id=? AND result='FAILURE'
                """, String.class, error.get("request_id").asText())).isEqualTo(code);
    }
}
