package com.iam.common;

import java.util.Arrays;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

final class LogRedactor {
    private static final String MASK = "[REDACTED]";
    private static final Set<String> BUSINESS_CODES = Arrays.stream(ErrorCode.values())
            .map(Enum::name).collect(Collectors.toUnmodifiableSet());
    private static final Pattern PRIVATE_KEY = Pattern.compile(
            "(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\\z)");
    // 这些来源可能回显整行无字段名的数据，不能按空格或逗号截断。
    private static final Pattern RAW_LINE = Pattern.compile(
            "(?i)(\\b(?:Set-Cookie|Cookie|Proxy-Authorization|Authorization|Parameters|Bind parameters|"
                    + "using generated security password|rejected password)\\h*[:=]\\h*|\\b(?:Failing row contains|rejected value)\\h+)"
                    + "[^\\r\\n]+");
    private static final Pattern FIELD = Pattern.compile(
            "(?i)(\\b(?:[\\w.-]{0,64}?(?:password(?:[_-]?hash)?|passwd|secret|ciphertext|token|ticket|"
                    + "kek(?:_v\\d+)?|private[_-]?key|session[_-]?key|api[_-]?key|credentials?|csrf|"
                    + "session[_-]?ref|binding[_-]?id|(?:token|rejected)[_-]?version|"
                    + "session[_-]?id|open[_-]?id|union[_-]?id|code[_-]?verifier)|pwd|rt|jwt|wechat|"
                    + "invitation[_-]?(?:context|url)|cookie|set-cookie|authorization|js[_-]?code|phone[_-]?code|sms[_-]?code|"
                    + "auth(?:orization)?[_-]?code|code|__Host-[\\w-]+|JSESSIONID|state|nonce|"
                    + "密码|密钥|授权码|验证码)[\"']?\\h*[:=]\\s*)"
                    + "(\"(?:[^\"\\\\]++|\\\\.)*+(?:\"|\\z)|'(?:[^'\\\\]++|\\\\.)*+(?:'|\\z)|"
                    + "[^\\s&,;)}]+)");
    private static final Pattern HTTP_STATUS = Pattern.compile("[1-5]\\d{2}");
    private static final Pattern AUTH = Pattern.compile("(?i)(\\b(?:Bearer|Basic)\\h+)[\\w.+/=_~-]+");
    private static final Pattern USER_INFO = Pattern.compile("(://)[^\\s/@]+@");
    private static final Pattern PHONE = Pattern.compile(
            "(?<!\\d)(?:\\+86\\h*+)?(\\d(?:\\h*+\\d){2})(?:\\h*+\\d){4}\\h*+(\\d(?:\\h*+\\d){3})(?!\\d)");
    // JWT、随机凭证及独立的票据值可能出现在没有字段名的异常文本中。
    private static final Pattern OPAQUE = Pattern.compile(
            "(?i)(?<![\\w])(?:eyJ[\\w-]+\\.[\\w-]+\\.[\\w-]*|"
                    + "(?:ticket|token|secret|password|rt)-[\\w-]+|"
                    + "\\$2[aby]\\$\\d\\d\\$[./\\w]{53}|"
                    + "(?=[a-z0-9_+/-]{0,80}\\d)(?=[a-z0-9_+/-]{0,80}[a-z])[a-z0-9_+/-]{40,}={0,2})(?!\\w)");

    private LogRedactor() {}

    static String redact(String message) {
        if (message == null) return "";
        String result = PRIVATE_KEY.matcher(message).replaceAll(MASK);
        result = RAW_LINE.matcher(result).replaceAll("$1" + MASK);
        result = USER_INFO.matcher(result).replaceAll("$1" + MASK + "@");
        result = AUTH.matcher(result).replaceAll("$1" + MASK);
        result = FIELD.matcher(result).replaceAll(match -> {
            String value = match.group(2);
            if (match.group(1).startsWith("code") && (BUSINESS_CODES.contains(value)
                    || HTTP_STATUS.matcher(value).matches())) {
                return "$0";
            }
            return "$1" + MASK;
        });
        result = OPAQUE.matcher(result).replaceAll(MASK);
        return PHONE.matcher(result).replaceAll("$1****$2");
    }
}
