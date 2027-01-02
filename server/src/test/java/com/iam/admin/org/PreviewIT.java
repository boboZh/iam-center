package com.iam.admin.org;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

class PreviewIT extends MemberFixture {
    @Test
    void departmentBelongDoesNotExpandAndManageCountsDistinctStores() throws Exception {
        var result = ok(preview("AFFILIATIONS", member, body(List.of(dept), List.of())), 1);
        assertThat(result.get("affected_members").asInt()).isOne();
        assertThat(result.get("affected_stores").asInt()).isZero();
        assertThat(result.get("policy_revision").asLong()).isOne();
        assertThat(result.get("requires_relogin").asBoolean()).isFalse();
        assertThat(result.at("/affected_samples/0/display_name").asText()).isEqualTo("Alice");
        assertThat(result.at("/affected_samples/0/membership_id").asText()).isEqualTo(member.toString());
        assertThat(result.at("/affected_samples/0/role_ids").isEmpty()).isTrue();
        var both = ok(preview("AFFILIATIONS", member, body(List.of(a), List.of(hq, east))), 1);
        assertThat(both.get("affected_stores").asInt()).isEqualTo(2);
        var same = ok(preview("AFFILIATIONS", member, empty()), 1);
        assertThat(same.get("affected_members").asInt()).isZero();
        assertThat(same.get("affected_stores").asInt()).isZero();
        assertThat(same.get("requires_relogin").asBoolean()).isFalse();
        assertThat(same.get("affected_samples").size()).isZero();
        assertUnchanged();
    }

    @Test
    void compareEachRelationIndependentlyAndRejectExpiredConfirmation() throws Exception {
        link(member, "MANAGE", east);
        var overlap = ok(preview("AFFILIATIONS", member, body(List.of(), List.of(dept, east))), 1);
        assertThat(overlap.get("affected_stores").asInt()).isZero();
        String change = body(List.of(a), List.of(east));
        var direct = ok(preview("AFFILIATIONS", member, change), 1);
        assertThat(direct.get("affected_stores").asInt()).isOne();
        String baseline = direct.get("policy_revision").asText();
        ok(replace(member, body(List.of(), List.of(west))).header(POLICY, baseline), 2);
        error(replace(member, change).header(POLICY, baseline), 409, "VERSION_CONFLICT");
        assertThat(links(member)).containsExactly("MANAGE:" + west);
        var updated = ok(preview("AFFILIATIONS", member, change), 2);
        assertThat(updated.get("affected_stores").asInt()).isEqualTo(2);
        assertThat(updated.get("policy_revision").asLong()).isEqualTo(2);
    }

    @Test
    void nodeMoveCountsAllCurrentManagersAndCapsSamplesWithoutMutation() throws Exception {
        for (int i = 0; i < 21; i++) link(personal("Manager" + i), "MANAGE", east);
        UUID removed = personal("Removed");
        link(removed, "MANAGE", east);
        jdbc.update("UPDATE iam_account_tenant SET status='REMOVED',removed_at=now() WHERE id=?", removed);
        UUID both = personal("Both");
        link(both, "MANAGE", east);
        link(both, "MANAGE", west);
        var result = ok(preview("NODE", a, "{\"parent_id\":\"" + west + "\"}"), 1);
        assertThat(result.get("affected_members").asInt()).isEqualTo(21);
        assertThat(result.get("affected_stores").asInt()).isOne();
        assertThat(result.get("requires_relogin").asBoolean()).isFalse();
        assertThat(result.get("affected_samples").size()).isEqualTo(20);
        assertThat(result.toString()).doesNotContain(removed.toString(), both.toString());
        assertThat(jdbc.queryForObject("SELECT parent_id FROM iam_org_node WHERE id=?", UUID.class, a)).isEqualTo(dept);
        error(preview("AFFILIATIONS", removed, empty()), 404, "NOT_FOUND");
        assertUnchanged();
    }

    @Test
    void nodeSamplesPreserveOrdinaryNamesForBothSources() throws Exception {
        link(member, "MANAGE", east);
        for (String name : List.of("王兆一 O01", "一 381234O567", "一三八壹贰叁肆伍陆柒捌", "A 138-1234-5678",
                "１３８１２３４５６７８", "13812345678", "王兆一 O01（O&M）", "陆一 +86 13812345678")) {
            assertNodeNames(name, name);
        }
        String visible = "𠮷".repeat(90) + "138123456O";
        assertNodeNames(visible + "尾".repeat(40), visible);
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isOne();
    }

    private void assertNodeNames(String raw, String expected) throws Exception {
        String change = "{\"parent_id\":\"" + west + "\"}";
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", raw, member);
        assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                .isEqualTo(expected);
        jdbc.update("UPDATE iam_account_tenant SET member_name=NULL WHERE id=?", member);
        jdbc.update("""
                UPDATE iam_account SET display_name=? WHERE account_id=(
                    SELECT account_id FROM iam_account_tenant WHERE id=?)
                """, raw, member);
        assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                .isEqualTo(expected);
    }

    @Test
    void nodeSamplesRemainNonBlankAfterTruncation() throws Exception {
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "\u00a0".repeat(100) + "甲", member);
        link(member, "MANAGE", east);
        var result = ok(preview("NODE", a, "{\"parent_id\":\"" + west + "\"}"), 1);
        assertThat(result.at("/affected_samples/0/display_name").asText()).isEqualTo("***");
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isOne();
    }

    @Test
    void previewChecksSpecificWritePermissionAndClosedShape() throws Exception {
        String disable = "{\"status\":\"DISABLED\"}";
        permissions = Set.of("member.read", "org.read");
        error(preview("AFFILIATIONS", member, empty()), 403, "ACCESS_DENIED");
        error(preview("NODE", a, disable), 403, "ACCESS_DENIED");
        permissions = Set.of("org.status");
        ok(preview("NODE", a, disable), 1);
        error(preview("NODE", a, "{\"name\":\"Store\"}"), 403, "ACCESS_DENIED");
        error(preview("NODE", a, "{\"parent_id\":\"" + west + "\"}"), 403, "ACCESS_DENIED");
        error(preview("NODE", a, "{\"status\":\"DISABLED\",\"name\":\"Store\"}"), 400, "INVALID_REQUEST");
        error(preview("AFFILIATIONS", member, "{}"), 400, "INVALID_REQUEST");
        error(preview("ROLE", member, empty()), 400, "INVALID_REQUEST");
        error(write(post(base + "/preview"), "{\"kind\":\"NODE\",\"change\":{},\"other\":true}"),
                400, "INVALID_REQUEST");
        error(preview("NODE", a, disable).header("X-CSRF-Token", "extra"), 400, "INVALID_REQUEST");
        assertThat(jdbc.queryForObject("SELECT status FROM iam_org_node WHERE id=?", String.class, a)).isEqualTo("ACTIVE");
        assertUnchanged();
    }

    private void assertUnchanged() {
        assertThat(policy()).isOne();
        assertThat(links(member)).isEmpty();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE tenant_id=?", Integer.class, tenant))
                .isZero();
    }
}
