package com.iam.org.affiliation;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;

/** 在原始码点上定位号码。仅对参与遮蔽的字形取数值，姓名、标点和短工号保持原文。 */
final class MemberNameMask {
    static final int READ_WINDOW = 128;
    private static final int DISPLAY_LIMIT = 100;
    private static final int PHONE_LENGTH = 11;
    private static final int VISIBLE_PREFIX = 3;
    private static final int VISIBLE_SUFFIX = 4;
    private static final int MAX_NAME_GLYPHS = 3;

    private MemberNameMask() {}

    static String display(String name) {
        return render(name, false);
    }

    static String nodeSample(String name) {
        return render(name, true);
    }

    private record Glyph(int position, String digits, boolean han) {}

    private static String render(String name, boolean node) {
        int window = node ? DISPLAY_LIMIT : READ_WINDOW;
        int[] text = name.codePoints().limit(window).toArray();
        var out = new StringBuilder();
        var run = new ArrayList<Glyph>();
        int copied = 0;
        int circles = 0;
        for (int i = 0; i <= text.length; i++) {
            if (i < text.length) {
                int cp = text[i];
                // NodeImpact 已将 ASCII 数字换成星号。混合号码仍需把这些位置计入长度。
                long value = node && cp == '*' ? 0 : number(cp);
                if (value >= 0) {
                    run.add(new Glyph(i, Long.toString(value), Character.isLetter(cp)));
                    continue;
                }
                if (circle(cp) || (!run.isEmpty() && letterO(cp) && mayContinueNumber(text, i, node))) {
                    // 圆圈既可能是分隔符，也可能占一位零。先保留位置，等整段读完再判定。
                    run.add(new Glyph(i, "", false));
                    circles++;
                    continue;
                }
                if (separator(cp)) continue;
            }
            boolean clipped = i == window;
            // 先识别完整短工号。若把前缀 O 折算为零，和姓名中的单位字相加可能恰好凑足 11 位。
            int idStart = clipped ? 0 : shortIdStart(text, run);
            if (idStart > 0) {
                run.subList(0, idStart).clear();
                circles = 0;
            }
            if (circles > 0) {
                // “陆一（1381234O567）”中，括号外姓名不能算作号码的两位数字。
                int from = clipped ? 0 : separateNumberStart(text, run);
                int known = width(run, from, run.size());
                if (known < PHONE_LENGTH && known + circles >= PHONE_LENGTH) {
                    run.replaceAll(g -> g.digits().isEmpty() ? new Glyph(g.position(), "0", false) : g);
                } else {
                    // 已有完整号码时仍是分隔符，不改写真实首尾。普通短编号保留原文。
                    run.removeIf(g -> g.digits().isEmpty());
                }
                circles = 0;
            }
            if (run.isEmpty()) continue;
            var phone = phoneRange(text, run, clipped);
            if (node) {
                maskSample(text, run, phone);
            } else if (clipped) {
                // SQL 预读可能在任意一组或其后分隔符处结束，不能暴露可与尾号拼接的残段。
                out.append(new String(text, copied, phone.getFirst().position() - copied)).append("***");
                copied = i;
            } else {
                copied = appendPhone(text, phone, out, copied);
            }
            run.clear();
        }
        out.append(new String(text, copied, text.length - copied));
        if (out.codePointCount(0, out.length()) > DISPLAY_LIMIT) {
            out.setLength(out.offsetByCodePoints(0, DISPLAY_LIMIT));
        }
        return out.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85)
                ? "***" : out.toString();
    }

    private static int appendPhone(int[] text, List<Glyph> phone, StringBuilder out, int copied) {
        if (phone.isEmpty()) return copied;
        int start = phone.getFirst().position();
        var digits = new StringBuilder();
        for (var glyph : phone) digits.append(glyph.digits());
        if (start > copied && (text[start - 1] == '+' || text[start - 1] == '＋')
                && digits.length() >= PHONE_LENGTH + 2 && digits.indexOf("86") == 0) {
            start--;
            digits.delete(0, 2);
        }
        // 工号与手机号连写时作为一个整体，避免在拆分处重新拼出完整号码。
        // 保留姓名中的汉字数字时，歧义短号相应少显示前缀，仍遮蔽至少四位。
        int visible = Math.min(VISIBLE_PREFIX, digits.length() - (PHONE_LENGTH - VISIBLE_PREFIX));
        out.append(new String(text, copied, start - copied)).append(digits, 0, visible).append("****")
                .append(digits, digits.length() - VISIBLE_SUFFIX, digits.length());
        return phone.getLast().position() + 1;
    }

    private static void maskSample(int[] text, List<Glyph> run, List<Glyph> phone) {
        for (var glyph : run) {
            if (!glyph.han() || (!phone.isEmpty() && glyph.position() >= phone.getFirst().position()
                    && glyph.position() <= phone.getLast().position())) {
                text[glyph.position()] = '*';
            }
        }
    }

    private static List<Glyph> phoneRange(int[] text, List<Glyph> run, boolean clipped) {
        int length = width(run, 0, run.size());
        if (!clipped && (length < PHONE_LENGTH || shortUnitName(run))) return List.of();

        // 先确定完整号码的范围，禁止独立猜测首尾并分两次剥离。
        int start = run.getFirst().position();
        boolean afterHan = start > 0 && isHan(text[start - 1]);
        int end = run.getLast().position() + 1;
        boolean beforeHan = !clipped && end < text.length && isHan(text[end]);
        int prefix = 0;
        for (int i = 1; i <= 2 && i < run.size() && run.get(i - 1).han(); i++) {
            if (i > 1 && separated(run, i - 1)) break;
            prefix += run.get(i - 1).digits().length();
            int remaining = length - prefix;
            if (i == 1 && afterHan && prefix == 1) {
                // 王五 2024-000123：尾段仍按疑似号码保护，少显示一位前缀。
                if (remaining == PHONE_LENGTH - 1 && separated(run, i)) return run.subList(i, run.size());
                if (spaceBetween(text, run, i)) {
                    if (remaining == PHONE_LENGTH) return run.subList(i, run.size());
                    if (!clipped && remaining > PHONE_LENGTH) {
                        int to = independentGroups(text, run, beforeHan);
                        if (to > 0) return run.subList(i, to);
                    }
                }
                if (singlePhone(text, run, i, run.size(), remaining)) return run.subList(i, run.size());
            }
            if (clipped) continue;
            if (prefix >= PHONE_LENGTH && !shortUnitName(run.subList(0, i))) break;
            // 成对括号与独立空格已经界定完整号码，姓名本身也可能全由数字汉字组成，如“陆一”。
            boolean separateName = enclosed(text, run, i) || spaceBetween(text, run, i);
            if (separateName && (remaining == PHONE_LENGTH
                    || hasCountryCode(text, run, i, run.size(), remaining))) {
                return run.subList(i, run.size());
            }
            if (!afterHan && run.getFirst().digits().length() == 1) continue;
            if (singlePhone(text, run, i, run.size(), remaining) && nameBoundary(text, run, i)) {
                return run.subList(i, run.size());
            }
        }
        // 后置姓氏必须与后面的普通汉字相连，且前面恰好是一个号码，如“13812345678 万里”。
        if (beforeHan) {
            for (int i = run.size() - 1; i > 0 && run.size() - i <= 2 && run.get(i).han(); i--) {
                if (run.size() - i > 1 && width(run, i, run.size()) > VISIBLE_PREFIX) break;
                if (singlePhone(text, run, 0, i, width(run, 0, i))) return run.subList(0, i);
                if (separated(run, i)) break;
            }
        }
        return run;
    }

    // “王五”后有空白，且能验证完整的号码分组，才保留与其它号码或姓名并列的称呼。
    private static int independentGroups(int[] text, List<Glyph> run, boolean beforeHan) {
        int last = run.size() - 1;
        if (beforeHan && run.getLast().han() && run.getLast().digits().length() == 1
                && spaceBetween(text, run, last) && singlePhone(text, run, 1, last, width(run, 1, last))) {
            return last;
        }
        int digits = 0;
        for (int i = 1; i < last && digits < PHONE_LENGTH; i++) {
            digits += run.get(i).digits().length();
            if (digits == PHONE_LENGTH && separated(run, i + 1)
                    && singlePhone(text, run, 1, i + 1, digits)
                    && singlePhone(text, run, i + 1, run.size(), width(run, i + 1, run.size()))) {
                return run.size();
            }
        }
        return 0;
    }

    private static boolean isHan(int cp) {
        return Character.UnicodeScript.of(cp) == Character.UnicodeScript.HAN;
    }

    // “兆一”只有两个相连的汉字，不能仅因单位字展开后的位数就把姓名转成手机号。
    private static boolean shortUnitName(List<Glyph> run) {
        return run.size() <= MAX_NAME_GLYPHS
                && run.getLast().position() - run.getFirst().position() == run.size() - 1
                && run.stream().allMatch(Glyph::han)
                && run.stream().anyMatch(g -> g.digits().length() > PHONE_LENGTH);
    }

    // 先按原始字形判断姓名与工号边界，避免“兆”“亿”等单位字展开后改变工号长度。
    private static int shortIdStart(int[] text, List<Glyph> run) {
        int nameSize = 0;
        while (nameSize < run.size() && run.get(nameSize).han()) {
            if (nameSize > 0 && separated(run, nameSize)) return 0;
            nameSize++;
        }
        if (nameSize == 0 || nameSize > 2 || nameSize == run.size()
                || !(spaceBetween(text, run, nameSize) || enclosed(text, run, nameSize))) return 0;

        int start = run.getFirst().position();
        boolean afterHan = start > 0 && isHan(text[start - 1]);
        // 没有前置姓氏时仍保留“万一”等称呼，不把“千百 1234”这样的分组拆开。
        if (!afterHan && !(nameSize == 2 && run.get(1).digits().length() == 1
                && (run.getFirst().digits().equals("10000") || run.getFirst().digits().equals("1000000000000")))) {
            return 0;
        }
        int at = nameSize;
        if (letterO(text[run.get(at).position()])) at++;
        if (run.size() <= at || run.size() - at > 5) return 0;
        for (int i = at; i < run.size(); i++) {
            Glyph g = run.get(i);
            if (g.han() || g.digits().length() != 1 || (i > nameSize && separated(run, i))) return 0;
        }
        return at;
    }

    private static int separateNumberStart(int[] text, List<Glyph> run) {
        int at = 0;
        while (at < run.size() && run.get(at).han() && (at == 0 || !separated(run, at))) at++;
        if (at == 0 || at > 2 || at == run.size()) return 0;
        return enclosed(text, run, at) || spaceBetween(text, run, at) ? at : 0;
    }

    private static boolean nameBoundary(int[] text, List<Glyph> run, int at) {
        if (!separated(run, at)) {
            // 与姓名连写的整串汉字号码，如“赵千一三八一二三四五六七八”。
            return run.subList(at, run.size()).stream().allMatch(Glyph::han);
        }
        return spaceBetween(text, run, at);
    }

    private static boolean enclosed(int[] text, List<Glyph> run, int at) {
        int left = run.get(at).position() - 1;
        if (left > 0 && (text[left] == '+' || text[left] == '＋')) left--;
        int right = run.getLast().position() + 1;
        return right < text.length && ((text[left] == '(' && text[right] == ')')
                || (text[left] == '（' && text[right] == '）'));
    }

    private static boolean spaceBetween(int[] text, List<Glyph> run, int at) {
        if (!separated(run, at)) return false;
        for (int i = run.get(at - 1).position() + 1; i < run.get(at).position(); i++) {
            if (!Character.isWhitespace(text[i]) && !Character.isSpaceChar(text[i])) return false;
        }
        return true;
    }

    private static boolean hasCountryCode(int[] text, List<Glyph> run, int from, int to, int length) {
        int start = run.get(from).position();
        if (length != PHONE_LENGTH + 2 || start == 0 || to - from <= 2
                || (text[start - 1] != '+' && text[start - 1] != '＋')) return false;
        // 节点样本的 ASCII 数字已替换，不能再直接比较“86”。
        Glyph first = run.get(from);
        Glyph second = run.get(from + 1);
        return (first.digits().equals("8") || text[start] == '*')
                && (second.digits().equals("6") || text[second.position()] == '*');
    }

    // 仅在识别独立姓名时要求一个连续号码或 3-4-4 分组。其它分组仍整段遮蔽。
    private static boolean singlePhone(int[] text, List<Glyph> run, int from, int to, int length) {
        if (hasCountryCode(text, run, from, to, length)) {
            from += 2;
            length -= 2;
        }
        if (length != PHONE_LENGTH) return false;
        int digits = 0;
        int gaps = 0;
        for (int i = from; i < to; i++) {
            if (i > from && separated(run, i)) {
                if (digits != VISIBLE_PREFIX && digits != PHONE_LENGTH - VISIBLE_SUFFIX) return false;
                gaps++;
            }
            digits += run.get(i).digits().length();
        }
        return gaps == 0 || gaps == 2;
    }

    private static boolean separated(List<Glyph> run, int at) {
        return run.get(at).position() > run.get(at - 1).position() + 1;
    }

    private static int width(List<Glyph> run, int start, int end) {
        int length = 0;
        for (int i = start; i < end; i++) length += run.get(i).digits().length();
        return length;
    }

    private static boolean circle(int cp) {
        return switch (cp) {
            case '○', '◯', '⚪', '⭕', '◦', '∘', '◎', '●', '◉', '◌', '⚬', '⦿', 0x1f10d -> true;
            default -> false;
        };
    }

    private static boolean letterO(int cp) {
        return cp == 'O' || cp == 'o' || cp == 'Ｏ' || cp == 'ｏ';
    }

    // 仅当 O 确实是独立拉丁单词的开头时才结束数字段。不得跨过空格或括号读到下一个词。
    private static boolean mayContinueNumber(int[] text, int at, boolean node) {
        int previous = text[at - 1]; // 调用时已有数字段。
        if (!separator(previous) || number(previous) >= 0 || circle(previous)
                || (node && previous == '*')) return true;
        for (int i = at + 1; i < text.length; i++) {
            int cp = text[i];
            // 姓名中的撇号，如 OʼNeil。连续零形字母和竖线形字母仍可能是号码的一部分。
            if (cp == '\'' || cp == 'ʼ' || cp == '’' || letterO(cp)) continue;
            if (!Character.isLetter(cp) || Character.UnicodeScript.of(cp) != Character.UnicodeScript.LATIN) {
                return true;
            }
            if (!separator(cp)) return false;
        }
        // 后续字形不可见，按末位零或截断的号码保护。
        return true;
    }

    private static boolean separator(int cp) {
        if (plainSeparator(cp)) return true;
        if (cp < 128 || Character.UnicodeBlock.of(cp) == Character.UnicodeBlock.CJK_UNIFIED_IDEOGRAPHS) return false;
        // 仅对分组判定做兼容分解。部分字母分解为多个空格、修饰符或组合标记。
        String folded = Normalizer.normalize(Character.toString(cp), Normalizer.Form.NFKC);
        return folded.codePoints().allMatch(MemberNameMask::plainSeparator);
    }

    private static boolean plainSeparator(int cp) {
        return !Character.isLetter(cp) || Character.getType(cp) == Character.MODIFIER_LETTER
                || switch (cp) {
                    // 单笔画及竖线形分隔符可混用。普通字母仍会结束本段，短编号保留原文。
                    case '丨', '丶', '丿', '亅', 'I', 'l', 'ı', 'Ι', 'ι', 'І', 'і', 'Ӏ', 'ӏ',
                            'ǀ', 'ǁ', 'ǂ', 'ǃ', 0x1426, 0x1427, 0x16c1,
                            0x115f, 0x1160, 0x1173, 0x1175,
                            // 点状字母及横线。兼容字形 ㆍ 和 ㆎ 分别折叠到 U+119E 和 U+11A1。
                            0x119e, 0x11a1, 0x11a2, 0x18df, 0xa78f, 0x3127 -> true;
                    default -> false;
                };
    }

    private static long number(int cp) {
        if (cp == 0x1f51f) return 10; // 🔟 属于符号类。
        int type = Character.getType(cp);
        if (type == Character.DECIMAL_DIGIT_NUMBER || type == Character.OTHER_NUMBER
                || type == Character.LETTER_NUMBER) return Character.getNumericValue(cp);
        // JDK 的 getNumericValue 不含汉字。只识别映射到单个字的兼容字形，如 六、⼋。
        if (type == Character.OTHER_SYMBOL || (cp >= 0xf900 && cp <= 0xfaff)
                || (cp >= 0x2f800 && cp <= 0x2fa1f)) {
            String normalized = Normalizer.normalize(Character.toString(cp), Normalizer.Form.NFKC);
            if (normalized.codePointCount(0, normalized.length()) != 1) return -1;
            cp = normalized.codePointAt(0);
        } else if (type != Character.OTHER_LETTER) {
            return -1;
        }
        return switch (cp) {
            case '零' -> 0;
            case '一', '壱', '壹', '幺', '弌', 0x2092a -> 1;
            case '㒃', '二', '两', '兩', '弍', '弐', '貮', '貳', '贰', 0x22390 -> 2;
            case '三', '仨', '叁', '参', '參', '叄', '弎', 0x20afd, 0x20b19, 0x22998, 0x23b1b -> 3;
            case '亖', '四', '肆', 0x20064, 0x200e2, 0x2626d -> 4;
            case '㐅', '㠪', '五', '伍', 0x20121 -> 5;
            case '六', '陆', '陸', 0x20aea -> 6;
            case '㭍', '七', '柒', '漆', 0x20001 -> 7;
            case '八', '捌' -> 8;
            case '九', '廾', '玖' -> 9;
            case '十', '拾', '什' -> 10;
            case '廿', '卄' -> 20;
            case '卅', 0x20983 -> 30;
            case '卌', 0x2098c, 0x2099c -> 40;
            case '百', '佰', '陌' -> 100;
            case '千', '仟', '阡' -> 1000;
            case '万', '萬' -> 10000;
            case '亿', '億' -> 100000000;
            case '兆' -> 1000000000000L;
            default -> -1;
        };
    }
}
