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
    @ExtendWith(OutputCaptureExtension.class)
    void affiliationWriteAndAuditOutageKeepTheSameServerRequestId(CapturedOutput output) throws Exception {
        UUID requestId = UUID.fromString("28051de4-33dd-42d1-831d-46070809469a");
        String clientId = "00000000-0000-4000-8000-a13812345678";
        link(member, "BELONG", a);
        jdbc.execute("ALTER TABLE iam_audit_log ADD CONSTRAINT reject_member_audits CHECK (false) NOT VALID");
        try {
            var failure = error(replace(member, body(List.of(b), List.of(west)))
                    .requestAttr(GlobalExceptionHandler.class.getName() + ".requestId", requestId)
                    .header("X-Request-Id", clientId), 500, "INTERNAL_ERROR");
            assertThat(failure.path("request_id").asText()).isEqualTo(requestId.toString());
            assertThat(output.getAll())
                    .contains("Affiliation audit unavailable for request " + requestId + " reason=INTERNAL_ERROR",
                            "Affiliation write failed for request " + requestId)
                    .doesNotContain(clientId, "13812345678", "test-only", "reject_member_audits", member.toString());
            assertThat(links(member)).containsExactly("BELONG:" + a);
            assertThat(policy()).isOne();
        } finally {
            jdbc.execute("ALTER TABLE iam_audit_log DROP CONSTRAINT reject_member_audits");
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
    void invisibleSeparatorsAndUnicodeDigitsAreMaskedForBothNameSources() throws Exception {
        for (String number : List.of("138\u200b1234\u200b5678", "１３８１２３４５６７８",
                "＋８６ １3８\u2060１２-3４\ufeff５６７８", "𝟙𝟛𝟠-１２３４-5678")) {
            jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "甲 " + number, member);
            assertVisibleName("甲 138****5678", number);
            useAccountName("乙 " + number);
            assertVisibleName("乙 138****5678", number);
        }
    }

    @Test
    void compatibleSeparatorsStayMaskedWhenEarlierDigitsShortenTheName() throws Exception {
        String grouped = "138＿1234＿5678";
        assertBothNameSources(grouped, "138****5678", grouped);
        String prefix = "甲".repeat(75);
        String raw = prefix + "１２３４５６７８９０１２３４５６７８９０乙" + grouped;
        String expected = prefix + "123****7890乙138****5678";
        assertBothNameSources(raw, expected, grouped);

        // 第 128 个码点为全角下划线，截断前须遮住可能与手机号尾号拼接的残段。
        String edge = "𠮷".repeat(90);
        String fragment = "138＿1234";
        assertBothNameSources(edge + fragment + " ".repeat(29) + "＿5678", edge + "***", fragment);
    }

    @Test
    void letterShapedDividersDoNotExposeNumbersAfterCompressionOrAtTheReadEdge() throws Exception {
        String prefix = "甲".repeat(75);
        String raw = prefix + "１".repeat(30) + "乙";
        String edge = "𠮷".repeat(90);
        for (String gap : List.of("ㆍ", "ᆞ", "ㆎ", "ᆡ", "ᆢ", "ᣟ", "ꞏ", "ㄧ")) {
            assertBothNameSources(raw + "138-1234" + gap + "5678", prefix + "111****1111乙138****5678", "138-1234");
            assertBothNameSources(edge + "138-1234" + " ".repeat(29) + gap + "5678", edge + "***", "138-1234");
            assertThat(MemberDirectory.displayName("甲" + gap + "乙 2026")).isEqualTo("甲" + gap + "乙 2026");
        }
    }

    @Test
    void circleAsZeroCannotExposeSevenDigitsAlongsideTheAccountTail() throws Exception {
        String prefix = "甲".repeat(75);
        String raw = prefix + "１".repeat(30) + "乙";
        jdbc.update("""
                UPDATE iam_account SET phone='13812340567'
                WHERE account_id=(SELECT account_id FROM iam_account_tenant WHERE id=?)
                """, member);
        for (String zero : List.of("○", "◯", "🄍", "⚪", "⭕", "O", "Ｏ", "o", "ｏ")) {
            String phone = "1381234" + zero + "567";
            assertBothNameSources(raw + phone, prefix + "111****1111乙138****0567", "1381234");
            var row = ok(list(), 1).at("/items/0");
            assertThat(row.get("phone_masked").asText()).isEqualTo("138****0567");
            assertThat(row.get("display_name").asText()).doesNotContain("1381234", phone);
            assertThat(MemberDirectory.displayName("138" + zero + "1234" + zero + "0567")).isEqualTo("138****0567");
            assertThat(MemberDirectory.displayName("工号12" + zero + "3")).isEqualTo("工号12" + zero + "3");
        }
        for (String zero : List.of("O", "o", "Ｏ", "ｏ")) {
            assertBothNameSources(raw + "1381234567" + zero, prefix + "111****1111乙138****5670", "1381234");
            assertBothNameSources(raw + "138123456" + zero + zero, prefix + "111****1111乙138****5600", "1381234");
            assertBothNameSources(raw + "1381234567-" + zero + "备注", prefix + "111****1111乙138****5670备注", "1381234");
            assertBothNameSources(raw + "1381234567" + zero + "备注", prefix + "111****1111乙138****5670备注", "1381234");
        }
        for (String note : List.of("（OPS）", "（OʼNeil）", " / Tom", " [Owner]")) {
            assertBothNameSources("甲".repeat(66) + "１".repeat(34) + "乙1381234567-O" + note,
                    "甲".repeat(66) + "111****1111乙138****5670" + note, "1381234");
            assertBothNameSources("1381234567 Ｏ" + note, "138****5670" + note, "1381234");
        }
        // 前段压缩后，第二段的 O、连续零形字母或其后分隔符恰好占满 128 个码点。
        for (String end : List.of("O", "oㆍ", "Ｏｏ", "ｏ-Ｏ")) {
            for (String gap : List.of("ㆍ", "O")) {
                String first = prefix + "１".repeat(21) + gap + "１".repeat(23 - end.length()) + "乙";
                assertBothNameSources(first + "1381234" + end + "567", prefix + "111****1111乙***", "1381234");
            }
        }
        assertBothNameSources("甲".repeat(68) + "１".repeat(32) + "乙1381234🄍678",
                "甲".repeat(68) + "111****1111乙138****0678", "1381234");
        assertThat(MemberDirectory.displayName("138○○○○0567")).isEqualTo("138****0567");
        assertThat(MemberDirectory.displayName("1234567890 OʼNeil")).isEqualTo("1234567890 OʼNeil");
        assertThat(MemberDirectory.displayName("1234567890（OʼNeil）")).isEqualTo("1234567890（OʼNeil）");
    }

    @Test
    void numericGlyphsCannotExposeLaterNumbersThroughEitherNameSource() throws Exception {
        String prefix = "甲".repeat(75);
        String first = prefix + "１２３４５６７８９０".repeat(3) + "乙";
        for (String number : List.of("1381234567⑧", "138①2345678", "¹³⁸-₁₂③④-５６７８", "138⑫345678")) {
            assertBothNameSources(first + number, prefix + "123****7890乙138****5678", number.substring(0, 7));
        }
        String edge = "𠮷".repeat(90);
        assertBothNameSources(edge + "1381234" + " ".repeat(30) + "⑤678", edge + "***", "1381234");
        assertBothNameSources(edge + "①3812345678", edge + "138****567", "①381234");
        String shortName = "Ａ组①$2\\³ ⑫";
        assertThat(MemberDirectory.displayName(shortName)).isEqualTo(shortName);
        assertThat(MemberDirectory.displayName("+⑧⑥ ①3812345678")).isEqualTo("138****5678");
    }

    @Test
    void numericKeycapsAndChineseDigitsStayMaskedForBothSources() throws Exception {
        String prefix = "甲".repeat(75);
        String first = prefix + "１２３４５６７８９０".repeat(3) + "乙";
        for (String number : List.of("138🔟345678", "138-🔟-345678", "1381234五678", "一三八壹贰叁肆伍陆柒捌")) {
            assertBothNameSources(first + number, prefix + "123****7890乙138****5678", number);
        }
        String edge = "𠮷".repeat(90);
        for (String end : List.of("五", "🔟")) {
            assertBothNameSources(edge + "1381234" + " ".repeat(30) + end + "5678", edge + "***", "1381234");
        }
        assertBothNameSources(prefix + "①".repeat(30) + "乙1381234五678", prefix + "111****1111乙138****5678", "1381234");
        assertThat(MemberDirectory.nodeSampleName("一三八壹贰叁肆伍陆柒捌")).isEqualTo("*".repeat(11));
        assertThat(MemberDirectory.nodeSampleName("王五")).isEqualTo("王五");
        assertThat(MemberDirectory.displayName("王五与李四")).isEqualTo("王五与李四");
        assertThat(MemberDirectory.displayName("🔟812345678")).isEqualTo("108****5678");
        assertThat(MemberDirectory.displayName("138123456🔟")).isEqualTo("138****5610");
        assertThat(MemberDirectory.displayName("138🔟3🔟5678")).isEqualTo("138****5678");
        assertThat(MemberDirectory.displayName("OʼNeil 组🔟")).isEqualTo("OʼNeil 组🔟");
    }

    @Test
    void modifierGapsCannotSwallowNumericSymbolsOrExposeLaterNumbers() throws Exception {
        String prefix = "甲".repeat(75);
        String first = prefix + "１２３４５６７８９０".repeat(3) + "乙";
        for (String number : List.of("138ʼ1234ʼ5678", "138ʻ1234ʹ5678", "138ʼ🔟ʼ345678", "138ʼ①234ʼ五678")) {
            assertBothNameSources(first + number, prefix + "123****7890乙138****5678", number);
        }
        String edge = "𠮷".repeat(90);
        assertBothNameSources(edge + "1381234" + " ".repeat(30) + "ʼ5678", edge + "***", "1381234");
        assertThat(MemberDirectory.displayName("DʼArcy ①ʹ②")).isEqualTo("DʼArcy ①ʹ②");
        assertThat(MemberDirectory.nodeSampleName("138ʼ🔟ʼ345678")).isEqualTo("***ʼ*ʼ******");
    }

    @Test
    void compatibleHanDigitsRemainHiddenAfterEarlierGroupsShrink() throws Exception {
        String prefix = "甲".repeat(75);
        String first = String.join("ʼ", java.util.Collections.nCopies(3, "１２３４５６７８９０"));
        assertBothNameSources(prefix + first + "乙138ʼ🔟ʼ345\uf9d178",
                prefix + "123****7890乙138****5678", "138ʼ🔟ʼ345");
        for (String six : List.of("六", "陸", "\uf9d1", "\uf9d3", "𠫪")) {
            assertBothNameSources(prefix + "①".repeat(30) + "乙13812345" + six + "78",
                    prefix + "111****1111乙138****5678", "1381234");
        }
        String edge = "𠮷".repeat(90);
        assertBothNameSources(edge + "1381234" + " ".repeat(30) + "\uf9d1678", edge + "***", "1381234");
        String han = "一三八一二三四五六七八";
        assertBothNameSources(han.repeat(2), "138****5678", han);
        assertBothNameSources("王五 " + han, "王五 138****5678", han);
        assertBothNameSources("1381234567⼋", "138****5678", "1381234");
        assertBothNameSources("138🈩2345678", "138****5678", "138🈩234");
    }

    @Test
    void adjacentPhoneKeepsOrdinaryNameAndItsSearchKey() throws Exception {
        assertBothNameSources("王五 +86 13812345678", "王五 138****5678", "1381234");
        for (String gap : List.of("", " ", "ʼ")) {
            assertBothNameSources("王五" + gap + "13812345678", "王五" + gap + "138****5678", "1381234");
            assertThat(ok(list().param("query", "王五"), 1).path("items").size()).isOne();
        }
        assertBothNameSources("张三（１３８１２３４５６７８）", "张三（138****5678）", "１３８１２３４");
        assertThat(MemberDirectory.displayName("13812345678 一鸣")).isEqualTo("138****5678 一鸣");
        assertThat(MemberDirectory.displayName("李四与王五 2026")).isEqualTo("李四与王五 2026");
    }

    @Test
    void mixedStrokeAndCompatibilityGapsStayMaskedAfterEarlierGroupsShrink() throws Exception {
        String prefix = "甲".repeat(75);
        String ten = "１".repeat(10);
        for (String gap : List.of("丨", "\ufe70", "\ufc5e")) {
            String first = prefix + String.join(gap, ten, ten, ten) + "乙";
            for (String grouped : List.of("138I1234ǀ5678", "138ǀ1234I5678", "138" + gap + "1234" + gap + "5678")) {
                assertBothNameSources(first + grouped, prefix + "111****1111乙138****5678", grouped);
            }
        }
        assertBothNameSources("王五 138I1234I5678", "王五 138****5678", "138I1234");
        assertBothNameSources("+86 138I1234I5678", "138****5678", "138I1234");
    }

    @Test
    void groupingIsIndependentOfTheOtherDividerAndReadWindow() {
        String edge = "𠮷".repeat(90);
        for (String gap : List.of("丨", "⼁", "丶", "丿", "亅", "ǀ", "ǁ", "ǂ", "ǃ", "I", "Ｉ", "ᛁ", "Ӏ",
                "ᅵ", "ㅣ", "ￜ", "ᅳ", "ㅡ", "ￚ", "\ufe70", "\ufc5e", "\ufe71")) {
            assertThat(MemberDirectory.displayName("138" + gap + "1234ǀ5678")).isEqualTo("138****5678");
            assertThat(MemberDirectory.displayName(edge + "1381234" + " ".repeat(30) + gap + "5678"))
                    .isEqualTo(edge + "***");
            String label = "王" + gap + "乙 20" + gap + "26";
            assertThat(MemberDirectory.displayName(label)).isEqualTo(label);
        }
        for (String label : List.of("王伟 001A2024A00001", "123456\ufe8d12345", "123456王12345")) {
            assertThat(MemberDirectory.displayName(label)).isEqualTo(label);
        }
    }

    @Test
    void hanTensContributeTheirFullWidthBeforeTruncationAndSearch() throws Exception {
        String prefix = "甲".repeat(75);
        String edge = "𠮷".repeat(90);
        for (String tens : List.of("廿", "卄", "卅", "卌", "𠦃", "𠦌", "𠦜")) {
            String value = switch (tens) {
                case "廿", "卄" -> "20";
                case "卅", "𠦃" -> "30";
                default -> "40";
            };
            assertBothNameSources(prefix + "１".repeat(30) + "乙1381234" + tens + "78",
                    prefix + "111****1111乙138****" + value + "78", "1381234");
            assertBothNameSources(edge + "1381234" + " ".repeat(30) + tens + "78", edge + "***", "1381234");
        }
    }

    @Test
    void joinedNumbersCannotExposeExtraDigitsAlongsideTheMaskedAccountPhone() throws Exception {
        String prefix = "甲".repeat(68);
        String first = prefix + "１".repeat(32) + "乙";
        String shown = prefix + "111****1111乙";
        jdbc.update("""
                UPDATE iam_account SET phone='13201234567'
                WHERE account_id=(SELECT account_id FROM iam_account_tenant WHERE id=?)
                """, member);
        assertBothNameSources(first + "一三廿-123-4567 / 13900001111", shown + "132****1111", "一三廿-123");
        var page = ok(list(), 1);
        assertThat(page.at("/items/0/phone_masked").asText()).isEqualTo("132****4567");
        assertThat(page.at("/items/0/display_name").asText()).isEqualTo(shown + "132****1111");
        assertBothNameSources(first + "一三十1234567 00001", shown + "131****0001", "一三十123");
        assertBothNameSources(first + "一三八12345678/13812345六七八", shown + "138****5678", "2345六七八");
        assertBothNameSources(first + "一三八-1234-5678/13900001111", shown + "138****1111", "一三八-123");
        assertBothNameSources(first + "13900001111/13812345六七八", shown + "139****5678", "六七八");
        assertBothNameSources(first + "千1234567 8901", shown + "100****8901", "千123");
        assertBothNameSources(first + "一千123456 78901", shown + "110****8901", "一千123");
        for (String head : List.of("一三八123", "一三8123", "一38123")) {
            assertBothNameSources(first + head + "45678 001", shown + "138****8001", head);
        }
        assertBothNameSources("一三廿12345678901" + " ".repeat(114) + "甲", "***", "一三廿");
    }

    @Test
    void ambiguousHanEdgesStayInsideTheSameMask() {
        for (String head : List.of("一三廿", "一三卄", "一三卅", "一三卌", "一三十", "一三拾", "一三百",
                "一三千", "一三𠦃", "一万", "一亿", "千", "一千", "百万", "兆一")) {
            for (String tail : List.of("-123-4567 / 13900001111", "1234567 8901", "12345678901",
                    "-12345678901", "12345678901 / 12345")) {
                String raw = "乙" + head + tail;
                assertThat(MemberDirectory.displayName(raw)).as(raw).matches("乙[0-9]{3}[*]{4}[0-9]{4}");
                assertThat(MemberDirectory.nodeSampleName(raw)).as(raw).matches("乙[* /-]+");
            }
        }
        assertThat(MemberDirectory.displayName("千百 1234")).isEqualTo("100****1234");
        assertThat(MemberDirectory.displayName("乙一三亿 1234")).isEqualTo("乙131****1234");
        assertThat(MemberDirectory.displayName("13812345678 百亿明")).isEqualTo("138****0000明");
        assertThat(MemberDirectory.nodeSampleName("13812345678 百亿明")).isEqualTo("*********** **明");
        for (String raw : List.of("一三八12345678 270", "一三八12345678/13812345六七八",
                "一三八12345678 001", "一三812345678 001", "一3812345678 001", "13900001111/13812345六七八")) {
            assertThat(MemberDirectory.displayName(raw)).as(raw).matches("[0-9]{3}[*]{4}[0-9]{4}");
            assertThat(MemberDirectory.nodeSampleName(raw)).as(raw).matches("[* /]+");
        }
    }

    @Test
    void independentNamesRemainSearchableForBothSources() throws Exception {
        for (String phone : List.of("13812345678", "１３８１２３４５６７８", "138-1234-5678")) {
            assertSearchable("赵千（" + phone + "）", "赵千（138****5678）", "赵千");
            assertSearchable("赵千(" + phone + ")", "赵千(138****5678)", "赵千");
        }
        for (String name : List.of("陆一", "伍一", "万一")) {
            assertSearchable(name + "（1381234O567）", name + "（138****0567）", name);
            assertSearchable(name + "（13812345678）", name + "（138****5678）", name);
            assertSearchable(name + "(+86 138-1234-5678)", name + "(138****5678)", name);
            assertSearchable(name + " 13812345678", name + " 138****5678", name);
        }
        assertSearchable("赵千（+86 138-1234-5678）", "赵千（138****5678）", "赵千");
        assertSearchable("赵千（1381234 5678）", "赵千（138****5678）", "赵千");
        assertSearchable("王五 1381234 5678", "王五 138****5678", "王五");
        assertSearchable("王五 138-1234-5678/13912345678", "王五 138****5678", "王五");
        assertSearchable("王五 138-1234-5678 一鸣", "王五 138****5678 一鸣", "一鸣");
        for (String name : List.of("万里", "万明", "万小明", "一鸣")) {
            assertSearchable("13812345678 " + name, "138****5678 " + name, name);
        }
        assertSearchable("王兆（01）", "王兆（01）", "王兆");
        assertSearchable("张一亿(O01)", "张一亿(O01)", "张一亿");
        for (String note : List.of("（OPS）", "（OʼNeil）", "(Oliver)", " / Owen", "［ＯＰＳ］")) {
            String label = "王兆一 O01" + note;
            assertSearchable(label, label, "王兆一");
        }
        assertBothNameSources("王百万 O1234567 8901", "王100****8901", "1234567");
        for (String raw : List.of("王兆一 01", "王兆一 2026", "王百万 123", "王百万 001", "万一 12345",
                "张一亿 01", "张一亿 2026", "王兆 O01", "王兆 01", "张一亿 O01",
                "王兆一 O01", "王百万 O123", "万一 Ｏ12345", "王百万 ｏ１２", "万一 o1234")) {
            assertSearchable(raw, raw, raw.substring(0, raw.indexOf(' ')));
        }
    }

    private void assertSearchable(String raw, String expected, String key) throws Exception {
        for (boolean account : List.of(false, true)) {
            if (account) useAccountName(raw);
            else jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", raw, member);
            assertVisibleName(expected, "1381234");
            assertThat(ok(list().param("query", key), 1).at("/items/0/display_name").asText()).isEqualTo(expected);
        }
    }

    @Test
    void hanUnitsDoNotTurnShortNamesIntoNumbers() {
        for (String name : List.of("王兆一", "赵千", "王百万", "万一", "张一亿")) {
            assertThat(MemberDirectory.displayName(name)).isEqualTo(name);
            assertThat(MemberDirectory.nodeSampleName(name)).isEqualTo(name);
            assertThat(MemberDirectory.displayName(name + " 138I1234ǀ5678")).isEqualTo(name + " 138****5678");
            assertThat(MemberDirectory.displayName(name + "一三八一二三四五六七八")).isEqualTo(name + "138****5678");
        }
        assertThat(MemberDirectory.displayName("1381234百8")).isEqualTo("138****1008");
        assertThat(MemberDirectory.displayName("1381234千")).isEqualTo("138****1000");
        assertThat(MemberDirectory.nodeSampleName("一三八一二三四千")).isEqualTo("********");
        assertThat(MemberDirectory.displayName("一三亿")).isEqualTo("131****0000");
        assertThat(MemberDirectory.displayName("一三亿13812345678")).isEqualTo("131****5678");
        assertThat(MemberDirectory.nodeSampleName("一三亿")).isEqualTo("***");
    }

    @Test
    void nameRemainsSearchableBesideHanNumbersShortIdsAndClippedGroups() throws Exception {
        for (String phone : List.of("一三八一二三四五六七八", "一3812345678")) {
            assertBothNameSources("王五" + phone, "王五138****5678", phone);
            assertThat(ok(list().param("query", "王五"), 1).path("items").size()).isOne();
        }
        assertBothNameSources("王五 13812345678" + " ".repeat(114) + "甲", "王五 ***", "1381234");
        assertBothNameSources("王五 2024-000123", "王五 20****0123", "2024-000123");
        assertThat(ok(list().param("query", "王五"), 1).path("items").size()).isOne();
        assertThat(MemberDirectory.displayName("王五 2025123456")).isEqualTo("王五 20****3456");
        assertThat(MemberDirectory.displayName("王五 2026")).isEqualTo("王五 2026");
    }

    private void assertBothNameSources(String raw, String expected, String hidden) throws Exception {
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", raw, member);
        assertVisibleName(expected, hidden);
        useAccountName(raw);
        assertVisibleName(expected, hidden);
    }

    @Test
    void mixedGroupingCannotExposeALaterNumberAfterMaskingShortensThePrefix() throws Exception {
        String prefix = "甲".repeat(75);
        String first = prefix + "1234567890＿1234567890乙";
        String fullWidth = prefix + "１２３４５６７８９０１２３４５６７８９０乙";
        for (String gap : List.of("・", "･", "∕", "⁄", "\u3164")) {
            String grouped = "138" + gap + "1234" + gap + "5678";
            assertBothNameSources(first + grouped, prefix + "123****7890乙138****5678", grouped);
            assertBothNameSources(fullWidth + grouped, prefix + "123****7890乙138****5678", grouped);
            String edge = "𠮷".repeat(90);
            String fragment = "138" + gap + "1234";
            assertBothNameSources(edge + fragment + gap.repeat(30) + "5678", edge + "***", fragment);
        }
    }

    @Test
    void punctuationAndInvisibleGapsJoinDigitsWithoutCrossingNames() {
        for (String gap : List.of("•", "∙", "‧", "。", "∕", "⁄", "ｰ", "ー", "\u0001", "\u115f", "\u1160", "\u3164", "\uffa0", "💠")) {
            assertThat(MemberDirectory.displayName("Ａ组138" + gap + "1234" + gap + "5678")).isEqualTo("Ａ组138****5678");
        }
        String ordinary = "123456・王乙･１２３４５";
        assertThat(MemberDirectory.displayName(ordinary)).isEqualTo(ordinary);
    }

    @Test
    void compatibleGroupingLeavesNonPhoneTextUnchanged() {
        for (String gap : List.of("＿", "︳", "﹏", "⁻", "₋", "﹒", "·", "․", "‥", "…", "︙", "︰", "﹙", "︶", "⁽", "₎")) {
            String label = "Ａ" + gap + "组 １２" + gap + "３ 乙";
            assertThat(MemberDirectory.displayName(label + "138" + gap + "1234" + gap + "5678"))
                    .isEqualTo(label + "138****5678");
        }
    }

    @Test
    void unicodePhoneFragmentsCannotLeakAtEitherCodePointBoundary() throws Exception {
        String prefix = "𠮷".repeat(90);
        String fragment = "１３８\u200b１２３４";
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?",
                prefix + fragment + "５６７８", member);
        assertVisibleName(prefix + "138****567", fragment);
        // 窗口结束在不可见分隔符上，不能留下能与 phone_masked 拼接的前七位。
        useAccountName(prefix + fragment + "\u200b".repeat(30) + "５６７８");
        assertVisibleName(prefix + "***", fragment);
        assertThat(MemberDirectory.displayName("Ａ组 １２\u200b３")).isEqualTo("Ａ组 １２\u200b３");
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
