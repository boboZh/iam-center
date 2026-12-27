package com.iam.tenant;

import java.io.IOException;
import java.io.InputStream;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import com.iam.common.InternalJson;
import com.iam.common.LogSanitizer;
import com.iam.tenant.MemberReadAccess.Scope;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.Globals;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.util.MultiValueMap;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
@RequestMapping(value = InternalMemberSecurity.PATH, produces = MediaType.APPLICATION_JSON_VALUE)
class InternalMemberController {
    private static final JsonFactory JSON = new JsonFactory();
    private final MemberReadAccess access;
    private final JdbcTemplate jdbc;
    private final ContentNegotiationManager negotiation;

    InternalMemberController(MemberReadAccess access, JdbcTemplate jdbc, ContentNegotiationManager negotiation) {
        this.access = access;
        this.jdbc = jdbc;
        this.negotiation = negotiation;
    }

    @ModelAttribute
    void prepareJson(ServletWebRequest request, HttpServletResponse response) throws HttpMediaTypeNotAcceptableException {
        InternalJson.prepareResponse(negotiation, request, response);
    }

    record Member(UUID account_id, String display_name, String phone_masked, String member_status) {}
    record ActiveMember(UUID membership_id, UUID account_id, String display_name, String phone_masked, String member_status) {}
    record Page(List<ActiveMember> items, long page, int size, long total) {}

    private static Member member(ResultSet row, int index) throws SQLException {
        String phone = row.getString("phone");
        return new Member(row.getObject("account_id", UUID.class), row.getString("name"),
                phone == null ? null : LogSanitizer.maskPhone(phone), row.getString("status"));
    }

    @GetMapping
    Page search(@AuthenticationPrincipal Scope scope, @RequestParam MultiValueMap<String, String> params,
                HttpServletRequest request) {
        if (request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null) throw invalid();
        // Tomcat 会跳过解码失败的参数。绑定后检查解析结果，避免将丢失的筛选条件当作未提供。
        if (Boolean.TRUE.equals(request.getAttribute(Globals.PARAMETER_PARSE_FAILED_ATTR))) {
            throw invalid();
        }
        long page = number(single(params, "page"), 1, 9007199254740991L);
        int size = (int) number(single(params, "size"), 20, 100);
        String term = single(params, "keyword");
        String condition = "";
        var args = new ArrayList<Object>();
        args.add(scope.tenant());
        if (term != null) {
            if (term.isBlank() || term.indexOf(0) >= 0) {
                throw invalid();
            }
            // 数字检索只走手机号分支，不能借全局脱敏展示名探测部分号码。
            String value = term.strip();
            if (value.matches("[0-9]{4}")) {
                condition = " AND right(a.phone, 4)=?";
                args.add(value);
            } else if (value.matches("(?U)[+0-9\\s]+")) {
                condition = " AND a.phone=?";
                args.add(InputNormalizer.phone(value));
            } else {
                condition = " AND (strpos(lower(m.member_name), lower(?))>0 OR strpos(lower(a.display_name), lower(?))>0)";
                args.add(value);
                args.add(value);
            }
        }
        args.add(size);
        args.add((page - 1) * size);
        String sql = """
                WITH matching AS NOT MATERIALIZED (
                    SELECT m.id,account_id, coalesce(nullif(member_name,''),display_name) AS name, phone, m.status, joined_at,
                        EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                            'iam:account:ver:' || a.account_id,
                            'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id)) AS guarded
                    FROM iam_account a JOIN iam_account_tenant m USING (account_id)
                    WHERE m.tenant_id=? AND a.account_type='PERSONAL' AND a.status='ACTIVE' AND m.status='ACTIVE' AND m.removed_at IS NULL
                    %s
                )
                SELECT counts.total, entries.* FROM (SELECT count(*) AS total FROM matching) counts
                LEFT JOIN (SELECT * FROM matching ORDER BY joined_at DESC, account_id LIMIT ? OFFSET ?) entries ON true
                ORDER BY joined_at DESC, account_id
                """.formatted(condition);
        return access.readEligibility(scope, () -> {
            if (!Set.of("keyword", "page", "size").containsAll(params.keySet())) throw invalid();
            return jdbc.query(sql, rows -> {
                rows.next();
                long total = rows.getLong("total");
                var items = new ArrayList<ActiveMember>();
                do {
                    if (rows.getObject("account_id") != null) {
                        if (rows.getBoolean("guarded")) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                        Member entry = member(rows, items.size());
                        items.add(new ActiveMember(rows.getObject("id", UUID.class), entry.account_id(),
                                entry.display_name(), entry.phone_masked(), entry.member_status()));
                    }
                } while (rows.next());
                return new Page(items, page, size, total);
            }, args.toArray());
        });
    }

    record InvitationGrant(UUID invitation_id) {}

    // 只暴露当前这次入企的依据。服务端证书确定产品，重复读取不触发产品侧重新授权。
    @GetMapping("/{account}/invitation-grant")
    InvitationGrant grant(@AuthenticationPrincipal Scope scope, @PathVariable String account,
                          HttpServletRequest request, HttpServletResponse response) {
        UUID id = InternalMemberSecurity.parseId(account);
        if (id == null || request.getQueryString() != null) throw invalid();
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        return access.read(scope, () -> {
            var ids = jdbc.queryForList("""
                    SELECT i.invitation_id FROM iam_account_tenant m
                    JOIN iam_account a USING(account_id)
                    JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                        AND i.accepted_account_id=m.account_id AND i.tenant_id=m.tenant_id
                    JOIN iam_invitation_product target ON target.invitation_id=i.invitation_id
                    JOIN iam_product p ON p.id=target.product_id
                    WHERE m.tenant_id=? AND m.account_id=? AND p.product_code=? AND i.status='ACCEPTED'
                      AND a.account_type='PERSONAL' AND a.status='ACTIVE'
                      AND m.status='ACTIVE' AND m.removed_at IS NULL
                      AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (?,
                          'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id))
                    """, UUID.class, scope.tenant(), id, scope.product(), "iam:account:ver:" + id);
            return new InvitationGrant(ids.isEmpty() ? null : ids.getFirst());
        });
    }

    @PostMapping(value = "/batch", consumes = MediaType.APPLICATION_JSON_VALUE)
    List<Member> batch(@AuthenticationPrincipal Scope scope, @RequestHeader(HttpHeaders.CONTENT_TYPE) MediaType type,
                       InputStream body) {
        var ids = ids(type, body, "account_ids");
        // 保留本租户原成员关系的状态和称呼，不按当前账号可用性过滤历史责任人。
        return access.read(scope, () -> jdbc.query("""
                SELECT DISTINCT ON (account_id) account_id, coalesce(nullif(member_name,''),display_name) AS name, phone, m.status
                FROM iam_account a JOIN iam_account_tenant m USING (account_id)
                WHERE m.tenant_id=? AND a.account_type='PERSONAL' AND m.account_id=ANY(?::uuid[])
                ORDER BY account_id, (m.status<>'REMOVED') DESC, m.removed_at DESC, m.joined_at DESC, m.id DESC
                """, InternalMemberController::member, scope.tenant(), new SqlArrayValue("uuid", ids.toArray())));
    }

    record EligibleAccount(UUID account_id, String display_name) {}
    record ActiveMembers(List<EligibleAccount> items) {}

    @PostMapping(value = "/active-batch", consumes = MediaType.APPLICATION_JSON_VALUE)
    ActiveMembers activeBatch(@AuthenticationPrincipal Scope scope, @RequestHeader(HttpHeaders.CONTENT_TYPE) MediaType type,
                              InputStream body, HttpServletRequest request, HttpServletResponse response) {
        if (request.getQueryString() != null) throw invalid();
        var ids = ids(type, body, "account_ids");
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        String sql = """
                SELECT a.account_id, coalesce(nullif(m.member_name,''),a.display_name) AS name,
                       (a.status='ACTIVE' AND m.status='ACTIVE' AND m.removed_at IS NULL) AS active,
                       EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                           'iam:account:ver:' || a.account_id::text,
                           'iam:membership:' || a.account_id::text || ':' || m.tenant_id::text || ':' || m.id::text)) AS guarded
                FROM iam_account a JOIN iam_account_tenant m USING (account_id)
                WHERE m.tenant_id=? AND m.account_id=ANY(?::uuid[]) AND a.account_type='PERSONAL' AND m.status<>'REMOVED'
                """;
        return access.readEligibility(scope, () -> {
            var items = new ArrayList<EligibleAccount>();
            jdbc.query(sql, row -> {
                // 先检查保护，再过滤无效成员，避免把变更中的账号当成已明确停用。
                if (row.getBoolean("guarded")) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                if (row.getBoolean("active")) {
                    items.add(new EligibleAccount(row.getObject("account_id", UUID.class), row.getString("name")));
                }
            }, scope.tenant(), new SqlArrayValue("uuid", ids.toArray()));
            return new ActiveMembers(items);
        });
    }

    // 流式读取唯一允许的字段，遇到第 201 个元素立即拒绝，不构造无界列表。
    static Set<UUID> ids(MediaType type, InputStream body, String field) {
        if (!InternalJson.supportsUtf8(type)) throw invalid();
        try (var input = JSON.createParser(InternalJson.utf8Body(body))) {
            if (input.nextToken() != JsonToken.START_OBJECT || !field.equals(input.nextFieldName())
                    || input.nextToken() != JsonToken.START_ARRAY) {
                throw invalid();
            }
            Set<UUID> ids = new HashSet<>();
            while (input.nextToken() != JsonToken.END_ARRAY) {
                if (input.currentToken() != JsonToken.VALUE_STRING || ids.size() >= 200) {
                    throw invalid();
                }
                UUID id = InternalMemberSecurity.parseId(input.getText());
                if (id == null || !ids.add(id)) {
                    throw invalid();
                }
            }
            if (ids.isEmpty() || input.nextToken() != JsonToken.END_OBJECT || input.nextToken() != null) {
                throw invalid();
            }
            return ids;
        } catch (IOException malformed) {
            throw invalid();
        }
    }

    private static String single(MultiValueMap<String, String> params, String key) {
        if (params.containsKey(key) && params.get(key).size() != 1) {
            throw invalid();
        }
        return params.getFirst(key);
    }

    private static long number(String raw, long fallback, long max) {
        if (raw == null) {
            return fallback;
        }
        try {
            long value = Long.parseLong(raw);
            if (value >= 1 && value <= max && raw.matches("[0-9]+")) {
                return value;
            }
        } catch (NumberFormatException ignored) {
            // 超出 long 或格式错误均为无效输入。
        }
        throw invalid();
    }

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_REQUEST);
    }
}
