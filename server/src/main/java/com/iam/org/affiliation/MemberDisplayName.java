package com.iam.org.affiliation;

/** 成员目录和影响预览使用同一展示名。只有独立的账号手机号字段需要脱敏。 */
public final class MemberDisplayName {
    // m 为任职，a 为账号。按 PostgreSQL 字符数截取，避免拆开补充平面字符。
    public static final String SQL = "left(coalesce(nullif(btrim(m.member_name), ''), a.display_name), 100)";

    private MemberDisplayName() {}

    public static String fromLabel(String label) {
        boolean blank = label.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85);
        return blank ? "***" : label;
    }
}
