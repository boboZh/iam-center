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
        assertThat(result.get("requires_relogin").asBoolean()).isTrue();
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
        assertThat(result.get("requires_relogin").asBoolean()).isTrue();
        assertThat(result.get("affected_samples").size()).isEqualTo(20);
        assertThat(result.toString()).doesNotContain(removed.toString(), both.toString());
        assertThat(jdbc.queryForObject("SELECT parent_id FROM iam_org_node WHERE id=?", UUID.class, a)).isEqualTo(dept);
        error(preview("AFFILIATIONS", removed, empty()), 404, "NOT_FOUND");
        assertUnchanged();
    }

    @Test
    void nodeSamplesMaskEveryDecimalDigitEvenWhenTheNumberIsTruncated() throws Exception {
        link(member, "MANAGE", east);
        String prefix = "𠮷".repeat(93);
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", prefix + "１3𝟠１２３４５６７８", member);
        var result = ok(preview("NODE", a, "{\"parent_id\":\"" + west + "\"}"), 1);
        assertThat(result.at("/affected_samples/0/display_name").asText()).isEqualTo(prefix + "*******");
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isOne();
    }

    @Test
    void nodeSamplesHideNumericGlyphsForBothSources() throws Exception {
        link(member, "MANAGE", east);
        String label = "甲①³₈⑫";
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", label, member);
        String change = "{\"parent_id\":\"" + west + "\"}";
        assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                .isEqualTo("甲****");
        jdbc.update("UPDATE iam_account_tenant SET member_name=NULL WHERE id=?", member);
        jdbc.update("UPDATE iam_account SET display_name=? WHERE account_id=(SELECT account_id FROM iam_account_tenant WHERE id=?)",
                label, member);
        assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                .isEqualTo("甲****");
        assertThat(policy()).isOne();
    }

    @Test
    void nodeSamplesAlsoMaskTheTenKeycapAtTheTruncationBoundary() throws Exception {
        link(member, "MANAGE", east);
        String prefix = "𠮷".repeat(99);
        jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", prefix + "🔟123", member);
        var result = ok(preview("NODE", a, "{\"parent_id\":\"" + west + "\"}"), 1);
        assertThat(result.at("/affected_samples/0/display_name").asText()).isEqualTo(prefix + "*");
        assertThat(policy()).isOne();
    }

    @Test
    void nodeSamplesHideTruncatedHanAndPreviouslyMaskedMixedNumbers() throws Exception {
        link(member, "MANAGE", east);
        String change = "{\"parent_id\":\"" + west + "\"}";
        String prefix = "𠮷".repeat(93);
        for (String raw : List.of("一三八一二三四五六七八", "13八1二③\uf9d15678")) {
            jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", prefix + raw, member);
            assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                    .isEqualTo(prefix + "*******");
        }
        jdbc.update("UPDATE iam_account_tenant SET member_name=NULL WHERE id=?", member);
        jdbc.update("UPDATE iam_account SET display_name=? WHERE account_id=(SELECT account_id FROM iam_account_tenant WHERE id=?)",
                "王五ʼ13812345\uf9d178", member);
        assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                .isEqualTo("王五ʼ***********");
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isOne();
    }

    @Test
    void bothNodeSampleSourcesDistinguishNamesFromJoinedNumbers() throws Exception {
        link(member, "MANAGE", east);
        assertNodeNames("乙一三廿-123-4567 / 13900001111", "乙***-***-**** / ***********");
        assertNodeNames("一三八12345678/13812345六七八", "***********/***********");
        assertNodeNames("一三八12345678 001", "*********** ***");
        assertNodeNames("乙千1234567 8901", "乙******** ****");
        assertNodeNames("乙一千123456 78901", "乙******** *****");
        assertNodeNames("𠮷".repeat(97) + "一三廿12345678", "𠮷".repeat(97) + "***");
        for (String phone : List.of("13812345678", "１３８１２３４５６７８")) {
            assertNodeNames("赵千（" + phone + "）", "赵千（***********）");
        }
        assertNodeNames("王五 +86 13812345678", "王五 +** ***********");
        assertNodeNames("赵千（+86 138-1234-5678）", "赵千（+** ***-****-****）");
        assertNodeNames("赵千（1381234 5678）", "赵千（******* ****）");
        assertNodeNames("千百 1234", "** ****");
        assertNodeNames("王五 138-1234-5678/13912345678", "王五 ***-****-****/***********");
        assertNodeNames("王五 138-1234-5678 一鸣", "王五 ***-****-**** 一鸣");
        assertNodeNames("13812345678 万里", "*********** 万里");
        assertNodeNames("王兆一 2026", "王兆一 ****");
        assertNodeNames("王百万 123", "王百万 ***");
        assertNodeNames("万一 12345", "万一 *****");
        assertNodeNames("王兆 O01", "王兆 O**");
        assertNodeNames("张一亿 2026", "张一亿 ****");
        assertNodeNames("张一亿 O01", "张一亿 O**");
        assertNodeNames("陆一（1381234O567）", "陆一（***********）");
        assertNodeNames("陆一（13812345678）", "陆一（***********）");
        assertNodeNames("伍一(+86 138-1234-5678)", "伍一(+** ***-****-****)");
        assertNodeNames("一三八1234567O", "***********");
        assertNodeNames("一三八1234567-O（OPS）", "**********-*（OPS）");
        assertNodeNames("一三八1234567 Ｏ（OʼNeil）", "********** *（OʼNeil）");
        assertNodeNames("王兆（01）", "王兆（**）");
        assertNodeNames("张一亿(O01)", "张一亿(O**)");
        assertNodeNames("王兆一 O01", "王兆一 O**");
        for (String note : List.of("（OPS）", "（OʼNeil）", "(Oliver)", " / Owen", "［ＯＰＳ］")) {
            assertNodeNames("王兆一 O01" + note, "王兆一 O**" + note);
        }
        assertNodeNames("王百万 O123", "王百万 O***");
        assertNodeNames("万一 Ｏ12345", "万一 Ｏ*****");
        assertNodeNames("王百万 ｏ１２", "王百万 ｏ**");
        assertNodeNames("万一 o1234", "万一 o****");
        assertNodeNames("王百万 O1234567 8901", "王** O******* ****");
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
    void nodeSamplesHandleLetterDividersAndCirclesInBothSources() throws Exception {
        link(member, "MANAGE", east);
        for (String gap : List.of("ㆍ", "ᆞ", "ㆎ", "ᆡ", "ᆢ", "ᣟ", "ꞏ", "ㄧ")) {
            assertNodeNames("一三八-一二三四" + gap + "五六七八", "***-****" + gap + "****");
        }
        for (String end : List.of("O", "oㆍ", "Ｏｏ", "ｏ-Ｏ")) {
            String prefix = "𠮷".repeat(93 - end.length());
            assertNodeNames(prefix + "一三八1二３四" + end + "567", prefix + "*******" + end);
        }
        for (String zero : List.of("○", "◯", "🄍", "⚪", "⭕", "O", "Ｏ")) {
            assertNodeNames("一三八1234" + zero + "五六七", "***********");
            assertNodeNames("138" + zero + "1234" + zero + "0567", "***" + zero + "****" + zero + "****");
        }
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isOne();
    }

    @Test
    void nodeSamplesKeepNamesAndHideHanGroupsIncludingTheWindowEdge() throws Exception {
        link(member, "MANAGE", east);
        String change = "{\"parent_id\":\"" + west + "\"}";
        for (String tens : List.of("廿", "卄", "卅", "卌")) {
            jdbc.update("UPDATE iam_account_tenant SET member_name=? WHERE id=?", "一三八一二三四" + tens + "七八", member);
            assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                    .isEqualTo("*".repeat(10));
        }
        jdbc.update("UPDATE iam_account_tenant SET member_name=NULL WHERE id=?", member);
        for (String phone : List.of("一三八一二三四五六七八", "一3812345678", "一三八一二三四廿七八")) {
            String prefix = "王五" + " ".repeat(98 - phone.length());
            jdbc.update("UPDATE iam_account SET display_name=? WHERE account_id=(SELECT account_id FROM iam_account_tenant WHERE id=?)",
                    prefix + phone + "甲", member);
            assertThat(ok(preview("NODE", a, change), 1).at("/affected_samples/0/display_name").asText())
                    .isEqualTo(prefix + "*".repeat(phone.length()));
        }
        assertThat(links(member)).containsExactly("MANAGE:" + east);
        assertThat(policy()).isOne();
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
