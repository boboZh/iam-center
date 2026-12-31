package com.iam.admin.org;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Actor;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.org.affiliation.AffiliationService;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.affiliation.MemberDirectory.Session;
import com.iam.org.command.NodeCommandService;
import com.iam.org.command.NodeCommandService.Workspace;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.accept.ContentNegotiationManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AffiliationIT extends MemberFixture {
    @Test
    void listAndAccessOnlyCurrentPersonalMembershipsWithMaskedPhones() throws Exception {
        UUID disabled = personal("B");
        UUID removed = personal("Former");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?", disabled);
        jdbc.update("UPDATE iam_account_tenant SET status='REMOVED', removed_at=now() WHERE id=?", removed);
        link(member, "MANAGE", east);
        link(member, "BELONG", a);
        var page = ok(list(), 1);
        assertThat(page.path("items").size()).isEqualTo(2);
        assertThat(page.has("next_cursor")).isFalse();
        var match = ok(list().param("query", "alice").param("node_id", east.toString())
                .param("status", "ACTIVE"), 1).path("items");
        assertThat(match.size()).isOne();
        assertThat(match.get(0).get("membership_id").asText()).isEqualTo(member.toString());
        assertThat(match.get(0).get("phone_masked").asText()).matches("[0-9]{3}\\*{4}[0-9]{4}");
        assertThat(match.get(0).size()).isEqualTo(4);
        assertThat(ok(list().param("status", "DISABLED"), 1).path("items").get(0).path("membership_id").asText())
                .isEqualTo(disabled.toString());
        assertThat(ok(list().param("role_id", UUID.randomUUID().toString()), 1).path("items").size()).isZero();
        var result = ok(detail(member), 1);
        assertThat(result.path("grants").size()).isZero();
        assertThat(result.path("policy_revision").asLong()).isOne();
        assertThat(result.get("affiliations")).isEqualTo(JSON.readTree(body(List.of(a), List.of(east))));
        for (UUID id : List.of(removed, actor.membershipId(), UUID.randomUUID())) {
            error(detail(id), 404, "NOT_FOUND");
            error(replace(id, empty()), id.equals(actor.membershipId()) ? 403 : 404,
                    id.equals(actor.membershipId()) ? "ACCESS_DENIED" : "NOT_FOUND");
        }
        error(replace(disabled, empty()), 403, "ACCESS_DENIED");
    }

    @Test
    @org.springframework.transaction.annotation.Transactional
    void roleFilterUsesOnlyCurrentGrantsWithinVisibleMembers() throws Exception {
        // 当前迁移到 V19，使用仅本事务可见的投影验证筛选，不引入角色或授权写入口。
        jdbc.execute("""
                CREATE TEMP TABLE iam_member_grant(tenant_id uuid, membership_id uuid,
                    role_id uuid, revoked_at timestamptz) ON COMMIT DROP
                """);
        UUID selected = UUID.randomUUID();
        UUID revoked = personal("Revoked");
        UUID hidden = personal("Outside");
        UUID delegate = personal("Delegate");
        link(delegate, "MANAGE", east);
        link(member, "BELONG", a);
        link(revoked, "BELONG", a);
        link(hidden, "BELONG", b);
        jdbc.update("""
                INSERT INTO iam_member_grant VALUES (?,?,?,NULL),(?,?,?,now()),(?,?,?,NULL),(?,?,?,NULL)
                """, tenant, member, selected, tenant, revoked, selected, tenant, hidden, selected,
                tenant, delegate, UUID.randomUUID());
        actor = new Actor(jdbc.queryForObject("SELECT account_id FROM iam_account_tenant WHERE id=?",
                UUID.class, delegate), delegate, tenant);
        role = UUID.randomUUID();
        roots = Set.of(east);
        var items = ok(list().param("role_id", selected.toString()), 1).get("items");
        assertThat(items.size()).isOne();
        assertThat(items.get(0).get("membership_id").asText()).isEqualTo(member.toString());
    }

    @Test
    void twoIndependentSetsAllowTwoHundredEachAndSuspendedLinksCanBeRemoved() throws Exception {
        var nodes = jdbc.queryForList("""
                INSERT INTO iam_org_node(tenant_id,parent_id,kind,name)
                SELECT ?,?, 'DEPARTMENT', 'Dept' || i FROM generate_series(1,200) AS i RETURNING id
                """, UUID.class, tenant, east);
        ok(replace(member, body(nodes, nodes)), 2);
        assertThat(links(member)).hasSize(400);
        var detail = ok(detail(member), 2).get("affiliations");
        assertThat(detail.get("belong_node_ids").size()).isEqualTo(200);
        assertThat(detail.get("manage_node_ids").size()).isEqualTo(200);
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", east);
        ok(replace(member, body(nodes, List.of())), 3);
        error(replace(member, body(nodes, nodes)), 400, "INVALID_REQUEST");
        ok(replace(member, empty()), 4);
        assertThat(links(member)).isEmpty();
    }

    @Test
    void invalidCursorValuesRequireRestartWithoutRelaxingOtherFilters() throws Exception {
        for (String cursor : List.of(" ", "", "\u00a0", "!", "a".repeat(2049))) {
            error(list().param("cursor", cursor), 409, "CURSOR_STALE");
        }
        error(list().param("cursor", "", "other"), 400, "INVALID_REQUEST");
        for (String field : List.of("query", "status", "limit", "node_id", "role_id")) {
            error(list().param(field, ""), 400, "INVALID_REQUEST");
        }
        for (String query : List.of("\u00a0\u0085", "a\0b", "𠮷".repeat(101))) {
            error(list().param("query", query), 400, "INVALID_REQUEST");
        }
        permissions = Set.of();
        error(list().param("cursor", " "), 403, "ACCESS_DENIED");
    }

    @Test
    void cursorBindsSessionFiltersAndPolicy() throws Exception {
        personal("Bob");
        var page = ok(list().param("limit", "1"), 1);
        String cursor = page.get("next_cursor").asText();
        var second = ok(list().param("limit", "1").param("cursor", cursor), 1);
        assertThat(page.at("/items/0/membership_id")).isNotEqualTo(second.at("/items/0/membership_id"));
        assertThat(second.has("next_cursor")).isFalse();
        error(list().param("cursor", cursor), 409, "CURSOR_STALE");
        error(list().param("limit", "1").param("cursor", cursor).param("query", "Alice"), 409, "CURSOR_STALE");
        UUID original = sid;
        sid = UUID.randomUUID();
        error(list().param("limit", "1").param("cursor", cursor), 409, "CURSOR_STALE");
        sid = original;
        ok(replace(member, body(List.of(a), List.of())), 2);
        error(list().param("limit", "1").param("cursor", cursor), 409, "CURSOR_STALE");
    }

    @Test
    void replaceBothSetsTogetherAndKeepVersionsIndependent() throws Exception {
        String initial = body(List.of(dept, a), List.of(east, a));
        var receipt = ok(replace(member, initial).header(POLICY, "1"), 2);
        assertThat(receipt.get("resource_id").asText()).isEqualTo(member.toString());
        assertThat(receipt.get("revision").asLong()).isEqualTo(2);
        assertThat(links(member)).hasSize(4);
        ok(replace(member, body(List.of(a, dept), List.of(a, east))), 2);
        var stale = error(replace(member, empty()).header(POLICY, "1"), 409, "VERSION_CONFLICT");
        assertThat(jdbc.queryForObject("""
                SELECT summary FROM iam_audit_log WHERE request_id=? AND result='FAILURE'
                """, String.class, stale.path("request_id").asText())).isEqualTo("VERSION_CONFLICT");
        assertThat(links(member)).hasSize(4);
        ok(replace(member, empty()), 3);
        assertThat(links(member)).isEmpty();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE target=? AND actor_id=? AND action='member.assign'
                  AND before_version=2 AND after_version=3 AND jsonb_array_length(before_state->'belong_node_ids')=2
                  AND after_state->'manage_node_ids'='[]'::jsonb AND affected_summary->>'affected_members'='1'
                """, Integer.class, member.toString(), actor.accountId())).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT org_authz_version=1 AND org_directory_version=1 AND policy_revision=3
                FROM iam_org_state WHERE tenant_id=?
                """, Boolean.class, tenant)).isTrue();
    }

    @Test
    void delegatedViewsClipLinksAndCannotOverwriteHiddenOrOwnMemberships() throws Exception {
        UUID delegate = personal("Delegate");
        UUID hidden = personal("Outside");
        link(delegate, "MANAGE", east);
        link(member, "BELONG", a);
        link(member, "MANAGE", west);
        link(hidden, "BELONG", b);
        actor = new Actor(jdbc.queryForObject("SELECT account_id FROM iam_account_tenant WHERE id=?",
                UUID.class, delegate), delegate, tenant);
        role = UUID.randomUUID();
        roots = Set.of(east);
        assertThat(ok(list(), 1).path("items").size()).isEqualTo(2);
        assertThat(ok(list().param("node_id", west.toString()), 1).path("items").size()).isZero();
        assertThat(ok(detail(member), 1).get("affiliations")).isEqualTo(JSON.readTree(body(List.of(a), List.of())));
        error(detail(hidden), 404, "NOT_FOUND");
        error(replace(member, empty()), 403, "ACCESS_DENIED");
        error(replace(delegate, empty()), 403, "ACCESS_DENIED");
        error(replace(hidden, body(List.of(a), List.of())), 404, "NOT_FOUND");
        UUID visible = personal("Within");
        link(visible, "BELONG", a);
        error(replace(visible, body(List.of(b), List.of())), 404, "NOT_FOUND");
        ok(replace(visible, body(List.of(a), List.of(east))), 2);
        assertThat(links(member)).hasSize(2);
    }

    @Test
    void invalidInactiveAndCrossTenantNodesLeaveOriginalRelationsIntact() throws Exception {
        link(member, "BELONG", a);
        UUID foreign = jdbc.queryForObject("""
                WITH t AS (INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?,'Other') RETURNING tenant_id),
                s AS (INSERT INTO iam_org_state(tenant_id) SELECT tenant_id FROM t RETURNING tenant_id)
                INSERT INTO iam_org_node(tenant_id,kind,name) SELECT tenant_id,'HQ','Other' FROM s RETURNING id
                """, UUID.class, code());
        error(replace(member, body(List.of(b), List.of(foreign))), 404, "NOT_FOUND");
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?", west);
        error(replace(member, body(List.of(b), List.of(east))), 400, "INVALID_REQUEST");
        jdbc.update("UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?", west);
        error(replace(member, body(List.of(), List.of(b))), 400, "INVALID_REQUEST");
        assertThat(links(member)).containsExactly("BELONG:" + a);
        assertThat(policy()).isOne();
    }

    @Test
    void simultaneousConfirmedReplacementsOnlyCommitOnce() throws Exception {
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var one = pool.submit(() -> {
                start.await();
                return mvc.perform(replace(member, body(List.of(a), List.of(east))).header(POLICY, "1"))
                        .andReturn().getResponse().getStatus();
            });
            var two = pool.submit(() -> {
                start.await();
                return mvc.perform(replace(member, body(List.of(b), List.of(west))).header(POLICY, "1"))
                        .andReturn().getResponse().getStatus();
            });
            start.countDown();
            assertThat(List.of(one.get(10, TimeUnit.SECONDS), two.get(10, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 409);
        }
        assertThat(links(member)).isIn(List.of("BELONG:" + a, "MANAGE:" + east),
                List.of("BELONG:" + b, "MANAGE:" + west));
        assertThat(policy()).isEqualTo(2);
    }

    @Test
    void auditFailureRollsBackRelationsAndBaseline() throws Exception {
        link(member, "BELONG", a);
        jdbc.execute("ALTER TABLE iam_audit_log ADD CONSTRAINT reject_assign CHECK (action<>'member.assign' OR result<>'SUCCESS') NOT VALID");
        try {
            error(replace(member, body(List.of(b), List.of(west))), 500, "INTERNAL_ERROR");
            assertThat(links(member)).containsExactly("BELONG:" + a);
            assertThat(policy()).isOne();
        } finally {
            jdbc.execute("ALTER TABLE iam_audit_log DROP CONSTRAINT reject_assign");
        }
    }

    @Test
    void deniedWritesAuditTheAuthenticatedWorkspace() throws Exception {
        var stale = write(put(base + "/members/" + member + "/affiliations"), empty())
                .with(request -> {
                    request.removeHeader(CONTEXT);
                    request.addHeader(CONTEXT, "2");
                    return request;
                });
        var foreign = write(put("/api/v2/tenants/" + UUID.randomUUID() + "/members/" + member + "/affiliations"), empty());
        for (var error : List.of(error(stale, 409, "ROLE_CONTEXT_CHANGED"), error(foreign, 403, "ACCESS_DENIED"))) {
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM iam_audit_log WHERE request_id=? AND result='FAILURE'
                    AND action='member.assign' AND actor_id=? AND membership_id=? AND tenant_id=?
                    AND target=? AND summary=?
                    """, Integer.class, error.get("request_id").asText(), actor.accountId(), actor.membershipId(),
                    tenant, member.toString(), error.get("code").asText())).isOne();
        }
        assertThat(policy()).isOne();
        assertThat(links(member)).isEmpty();
    }

    @Test
    void searchUsesOnlyVisibleNameAndExplicitPhoneKeys() throws Exception {
        String phone = jdbc.queryForObject("""
                SELECT phone FROM iam_account JOIN iam_account_tenant USING(account_id) WHERE id=?
                """, String.class, member);
        String masked = phone.substring(0, 3) + "****" + phone.substring(7);
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "Team " + phone, member);
        for (String hidden : List.of("Alice", phone.substring(1, 7), phone.substring(6))) {
            assertThat(ok(list().param("query", hidden), 1).path("items").size()).isZero();
        }
        for (String key : List.of("eam " + masked, phone, phone.substring(7))) {
            var page = ok(list().param("query", key), 1);
            assertThat(page.at("/items/0/display_name").asText()).isEqualTo("Team " + masked);
            assertThat(page.at("/items/0/phone_masked").asText()).isEqualTo(masked);
        }
    }

    @Test
    void searchFiltersBeforePaging() throws Exception {
        personal("Alice Two");
        personal("Unrelated");
        personal("Other");
        var first = ok(list().param("limit", "1").param("query", "ali"), 1);
        var second = ok(list().param("limit", "1").param("query", "ali")
                .param("cursor", first.get("next_cursor").asText()), 1);
        assertThat(second.at("/items/0/membership_id").asText()).isEqualTo(member.toString());
        assertThat(second.has("next_cursor")).isFalse();
    }

    @Test
    void groupedPhoneIsMaskedInMemberAndAccountNames() throws Exception {
        var phone = jdbc.queryForObject("""
                SELECT phone FROM iam_account JOIN iam_account_tenant USING(account_id) WHERE id=?
                """, String.class, member);
        String grouped = phone.substring(0, 3) + "\u00a0" + phone.substring(3, 7) + " " + phone.substring(7);
        String masked = phone.substring(0, 3) + "****" + phone.substring(7);
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "甲 " + grouped, member);
        var page = ok(list(), 1);
        assertThat(page.at("/items/0/display_name").asText().equals("甲 " + masked)).isTrue();
        assertThat(ok(detail(member), 1).get("display_name").asText().equals("甲 " + masked)).isTrue();
        jdbc.update("UPDATE iam_account_tenant SET member_name=NULL WHERE id=?", member);
        jdbc.update("""
                UPDATE iam_account SET display_name=? WHERE account_id=(
                    SELECT account_id FROM iam_account_tenant WHERE id=?)
                """, "乙 +86 " + grouped, member);
        assertThat(ok(list().param("query", grouped), 1).path("items").size()).isZero();
        assertThat(ok(list().param("query", "乙 " + masked), 1).path("items").size()).isOne();
        var impact = ok(preview("AFFILIATIONS", member, body(List.of(a), List.of())), 1);
        assertThat(impact.at("/affected_samples/0/display_name").asText().equals("乙 " + masked)).isTrue();
    }

    @Test
    void hyphenatedNumbersAreMaskedBeforeSearchAndDisplayForBothNameSources() throws Exception {
        String grouped = "138-1234-5678";
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "甲 " + grouped, member);
        assertVisibleName("甲 138****5678", grouped);

        useAccountName("乙 +86-" + grouped);
        assertVisibleName("乙 138****5678", grouped);
    }

    @Test
    void groupedNumbersAreMaskedAcrossDisplayAndReadWindowBoundaries() throws Exception {
        String prefix = "𠮷".repeat(90);
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?",
                prefix + "138‑1234－5678", member);
        assertVisibleName(prefix + "138****567", "138‑1234");

        // 第 128 个码点恰为连字符，预读窗口内只有前七位。
        String split = prefix + "138-1234" + "\u00a0".repeat(29) + "-5678";
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", split, member);
        assertVisibleName(prefix + "***", "138-1234");
        useAccountName(split);
        assertVisibleName(prefix + "***", "138-1234");
    }

    @Test
    void separatorsOnlyJoinNumericGroupsAndPreserveOrdinaryNames() {
        for (String separator : List.of("-", "‑", "—", "－", "−", ".", "·", "/", "_", " \u00a0- ")) {
            String name = "李-甲 138" + separator + "1234" + separator + "5678";
            assertThat(MemberDirectory.displayName(name)).isEqualTo("李-甲 138****5678");
        }
        assertThat(MemberDirectory.displayName("工号1234567-138-1234-5678")).isEqualTo("工号123****5678");
        assertThat(MemberDirectory.displayName("甲-12.34 班")).isEqualTo("甲-12.34 班");
    }

    private void useAccountName(String name) {
        jdbc.update("UPDATE iam_account_tenant SET member_name=NULL WHERE id=?", member);
        jdbc.update("""
                UPDATE iam_account SET display_name=? WHERE account_id=(
                    SELECT account_id FROM iam_account_tenant WHERE id=?)
                """, name, member);
    }

    private void assertVisibleName(String expected, String hidden) throws Exception {
        assertThat(ok(list().param("query", hidden), 1).path("items").size()).isZero();
        var page = ok(list().param("query", expected), 1);
        assertThat(page.at("/items/0/display_name").asText()).isEqualTo(expected);
        assertThat(ok(detail(member), 1).path("display_name").asText()).isEqualTo(expected);
        var impact = ok(preview("AFFILIATIONS", member, body(List.of(a), List.of())), 1);
        assertThat(impact.at("/affected_samples/0/display_name").asText()).isEqualTo(expected);
    }

    @Test
    void numericPrefixNeverLeavesAnIntactPhoneInTheResponse() throws Exception {
        String phone = jdbc.queryForObject("""
                SELECT phone FROM iam_account JOIN iam_account_tenant USING(account_id) WHERE id=?
                """, String.class, member);
        String grouped = phone.substring(0, 3) + " " + phone.substring(3, 7) + " " + phone.substring(7);
        for (String number : List.of(phone, grouped)) {
            jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "工号1234567 " + number, member);
            String masked = "工号123****" + phone.substring(7);
            var page = ok(list(), 1);
            var detail = ok(detail(member), 1);
            var impact = ok(preview("AFFILIATIONS", member, body(List.of(a), List.of())), 1);
            assertThat(page.at("/items/0/display_name").asText().equals(masked)).isTrue();
            assertThat(detail.get("display_name").asText().equals(masked)).isTrue();
            assertThat(impact.at("/affected_samples/0/display_name").asText().equals(masked)).isTrue();
        }
    }

    @Test
    void maskBeforeTruncatingLongDisplayNames() throws Exception {
        String phone = jdbc.queryForObject("""
                SELECT phone FROM iam_account JOIN iam_account_tenant USING(account_id) WHERE id=?
                """, String.class, member);
        String prefix = "𠮷".repeat(90);
        String masked = phone.substring(0, 3) + "****" + phone.substring(7);
        String expected = prefix + masked.substring(0, 10);
        for (String number : List.of(phone, phone.substring(0, 3) + " " + phone.substring(3))) {
            jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", prefix + number, member);
            var page = ok(list(), 1).at("/items/0");
            assertThat(page.get("phone_masked").asText().equals(masked)).isTrue();
            assertThat(page.get("display_name").asText().equals(expected)).isTrue();
            assertThat(ok(detail(member), 1).get("display_name").asText().equals(expected)).isTrue();
            var impact = ok(preview("AFFILIATIONS", member, body(List.of(a), List.of())), 1);
            assertThat(impact.at("/affected_samples/0/display_name").asText().equals(expected)).isTrue();
        }
        String spaced = phone.substring(0, 7) + "\u00a0".repeat(200) + phone.substring(7);
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", prefix + spaced, member);
        assertThat(ok(list(), 1).at("/items/0/display_name").asText().equals(prefix + "***")).isTrue();
    }

    @Test
    void strictRequestsAndDisconnectedAccess() throws Exception {
        assertThat(context.getBeansOfType(MemberAccessController.class)).isEmpty();
        assertThat(context.getBeansOfType(PreviewController.class)).isEmpty();
        assertThat(context.getBeansOfType(MemberAccessController.Access.class)).isEmpty();
        for (var request : List.of(list().param("limit", "101"), list().param("status", "REMOVED"),
                list().param("query", " "), list().param("node_id", "bad"), list().param("role_id", "bad"),
                list().param("limit", "1", "2"), list().param("other", "1"), list().header(CONTEXT, "1"),
                get(base + "/members"), replace(member, empty()).header(POLICY, "9007199254740992"))) {
            error(request, 400, "INVALID_REQUEST");
        }
        var many = IntStream.range(0, 201).mapToObj(i -> UUID.randomUUID()).toList();
        for (String invalid : List.of("{}", "{\"belong_node_ids\":[]}", empty() + "{}",
                empty().replace("}", ",\"unknown\":true}"), empty().replace("}", ",\"manage_node_ids\":[]}"),
                empty().replace("[]", "null"), body(List.of(a, a), List.of()), body(List.of(), many))) {
            error(replace(member, invalid), 400, "INVALID_REQUEST");
        }
        error(get(base + "/members").header(CONTEXT, "2"), 409, "ROLE_CONTEXT_CHANGED");
        error(get("/api/v2/tenants/" + UUID.randomUUID() + "/members").header(CONTEXT, "1"), 403, "ACCESS_DENIED");
        permissions = Set.of("member.read");
        error(replace(member, empty()), 403, "ACCESS_DENIED");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?", actor.membershipId());
        error(list(), 403, "ACCESS_DENIED");
    }
}

abstract class MemberFixture extends ContainerIntegrationTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String POLICY = "X-Policy-Revision";
    static final String CONTEXT = "X-Context-Version";
    @Autowired JdbcTemplate jdbc;
    @Autowired ApplicationContext context;
    @Autowired MemberDirectory directory;
    @Autowired AffiliationService affiliations;
    @Autowired CommandAudit audit;
    @Autowired NodeCommandService commands;
    MockMvc mvc;
    UUID tenant, hq, east, west, dept, a, b, member, sid = UUID.randomUUID(), role;
    String base;
    Actor actor;
    Set<String> permissions = Set.of("member.read", "member.assign", "org.update", "org.status", "org.move");
    Set<UUID> roots;

    @BeforeEach
    void setup() {
        tenant = jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES (?,'Test') RETURNING tenant_id",
                UUID.class, code());
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", tenant);
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account(username,password_hash,display_name,account_type)
                VALUES (?,'unused','Admin','TENANT_ADMIN') RETURNING account_id
                """, UUID.class, code());
        UUID admin = jdbc.queryForObject("""
                INSERT INTO iam_account_tenant(tenant_id,account_id,iam_role) VALUES (?,?,'TENANT_ADMIN') RETURNING id
                """, UUID.class, tenant, account);
        actor = new Actor(account, admin, tenant);
        member = personal("Alice");
        hq = node(null, "HQ");
        east = node(hq, "REGION");
        west = node(hq, "REGION");
        dept = node(east, "DEPARTMENT");
        a = node(dept, "STORE");
        b = node(west, "STORE");
        roots = Set.of(hq);
        base = "/api/v2/tenants/" + tenant;
        MemberAccessController.Access access = (http, version, csrf) -> {
            if (!"GET".equals(http.getMethod()) && (!"test-only".equals(csrf)
                    || !"https://iam.test".equals(http.getHeader("Origin")))) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            var workspace = new Workspace(actor, "1", action -> {
                assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isTrue();
                if (http.getRequestURI().endsWith("/preview")) {
                    assertThat(TransactionSynchronizationManager.isCurrentTransactionReadOnly()).isTrue();
                    assertThat(jdbc.queryForObject("SHOW transaction_read_only", String.class)).isEqualTo("on");
                }
                if (!permissions.contains(action)) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                return roots;
            });
            return new Session(workspace, sid, role, 1);
        };
        var negotiation = new ContentNegotiationManager();
        mvc = MockMvcBuilders.standaloneSetup(new MemberAccessController(access, directory, affiliations, audit, negotiation),
                new PreviewController(access, affiliations, commands, negotiation))
                .setControllerAdvice(new GlobalExceptionHandler()).build();
    }

    String code() { return "m" + UUID.randomUUID().toString().substring(0, 10).replace("-", ""); }

    UUID personal(String label) {
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                VALUES (?,'unused',?,'PERSONAL') RETURNING account_id
                """, UUID.class, String.valueOf(java.util.concurrent.ThreadLocalRandom.current()
                .nextLong(13000000000L, 14000000000L)), label);
        return jdbc.queryForObject("INSERT INTO iam_account_tenant(tenant_id,account_id) VALUES (?,?) RETURNING id",
                UUID.class, tenant, account);
    }

    UUID node(UUID parent, String kind) {
        UUID id = jdbc.queryForObject("INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (?,?,?,?) RETURNING id",
                UUID.class, tenant, parent, kind, code());
        if ("STORE".equals(kind)) jdbc.update("""
                INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage) VALUES (?,?,?,'REGULAR')
                """, tenant, id, code());
        return id;
    }

    void link(UUID who, String relation, UUID node) {
        jdbc.update("INSERT INTO iam_member_node VALUES (?,?,?,?)", tenant, who, node, relation);
    }

    List<String> links(UUID who) {
        return jdbc.queryForList("""
                SELECT relation || ':' || node_id FROM iam_member_node
                WHERE tenant_id=? AND membership_id=? ORDER BY relation,node_id
                """, String.class, tenant, who);
    }

    long policy() {
        return jdbc.queryForObject("SELECT policy_revision FROM iam_org_state WHERE tenant_id=?", Long.class, tenant);
    }

    String body(List<UUID> belong, List<UUID> manage) throws Exception {
        return JSON.writeValueAsString(java.util.Map.of("belong_node_ids", belong, "manage_node_ids", manage));
    }

    String empty() { return "{\"belong_node_ids\":[],\"manage_node_ids\":[]}"; }

    MockHttpServletRequestBuilder list() { return get(base + "/members").header(CONTEXT, "1"); }
    MockHttpServletRequestBuilder detail(UUID id) {
        return get(base + "/members/" + id + "/access").header(CONTEXT, "1");
    }

    MockHttpServletRequestBuilder replace(UUID id, String json) {
        return write(put(base + "/members/" + id + "/affiliations"), json);
    }

    MockHttpServletRequestBuilder preview(String kind, UUID id, String json) {
        return write(post(base + "/preview"), "{\"kind\":\"" + kind + "\",\"id\":\"" + id + "\",\"change\":" + json + "}");
    }

    MockHttpServletRequestBuilder write(MockHttpServletRequestBuilder request, String json) {
        return request.contentType("application/json").header(CONTEXT, "1").header("X-CSRF-Token", "test-only")
                .header("Origin", "https://iam.test").content(json);
    }

    JsonNode ok(MockHttpServletRequestBuilder request, long revision) throws Exception {
        var result = mvc.perform(request).andExpect(status().isOk()).andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string(POLICY, Long.toString(revision))).andReturn();
        return JSON.readTree(result.getResponse().getContentAsByteArray());
    }

    JsonNode error(MockHttpServletRequestBuilder request, int expected, String code) throws Exception {
        var result = mvc.perform(request).andExpect(status().is(expected)).andReturn();
        JsonNode body = JSON.readTree(result.getResponse().getContentAsByteArray());
        assertThat(body.path("code").asText()).isEqualTo(code);
        return body;
    }
}
