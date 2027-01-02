package com.iam.tenant;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import com.iam.tenant.MemberReadAccess.Scope;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
@RequestMapping(value = InternalMemberSecurity.RELATIONS, produces = MediaType.APPLICATION_JSON_VALUE)
class InternalMembershipController {
    private final MemberReadAccess access;
    private final JdbcTemplate jdbc;
    private final ContentNegotiationManager negotiation;
    private final boolean legacyRoster;

    InternalMembershipController(MemberReadAccess access, JdbcTemplate jdbc, ContentNegotiationManager negotiation,
                                 Optional<ProductAdminService> legacyAdmins) {
        this.access = access;
        this.jdbc = jdbc;
        this.negotiation = negotiation;
        this.legacyRoster = legacyAdmins.isPresent();
    }

    @ModelAttribute
    void prepare(ServletWebRequest request, HttpServletResponse response) throws HttpMediaTypeNotAcceptableException {
        InternalJson.prepareResponse(negotiation, request, response);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        if (request.getRequest().getQueryString() != null || request.getHeader(HttpHeaders.AUTHORIZATION) != null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    sealed interface Result permits Known, Unknown {}
    record Known(UUID membership_id, UUID account_id, String membership_status, String account_status,
                 long membership_version, String display_name, boolean product_admin, long admin_version) implements Result {}
    record Unknown(UUID membership_id, String membership_status) implements Result {}
    record Verification(List<Result> items) {}

    @PostMapping(value = "/verify", consumes = MediaType.APPLICATION_JSON_VALUE)
    Verification verify(@AuthenticationPrincipal Scope scope, @RequestHeader(HttpHeaders.CONTENT_TYPE) MediaType type,
                        InputStream body) {
        var ids = InternalMemberController.ids(type, body, "membership_ids");
        return access.readEligibility(scope, () -> lookup(scope, ids));
    }

    private Verification lookup(Scope scope, Set<UUID> ids) {
        var remaining = new HashSet<>(ids);
        var items = new ArrayList<Result>(ids.size());
        // V2 保留核验响应中的未授权初值，SQL 本身不能依赖旧名单表。
        var parameters = new ArrayList<Object>();
        parameters.add(scope.tenant());
        parameters.add(new SqlArrayValue("uuid", ids.toArray()));
        String adminColumns = "false AS effective, 1 AS admin_version";
        String adminJoin = "";
        if (legacyRoster) {
            adminColumns = """
                    g.membership_id IS NOT NULL AND g.revoked_at IS NULL AND m.membership_status='ACTIVE'
                        AND m.account_status='ACTIVE' AS effective, coalesce(g.admin_version,1) AS admin_version
                    """;
            adminJoin = """
                    LEFT JOIN iam_product_admin g ON g.tenant_id=m.tenant_id AND g.membership_id=m.id
                        AND g.product_id=(SELECT id FROM iam_product WHERE product_code=?)
                    """;
            parameters.add(scope.product());
        }
        // 以请求集为左表。外企业和非个人没有可联接的关系，连保护状态也不披露。
        jdbc.query("""
                WITH people AS (
                    SELECT m.id,m.account_id,m.status AS membership_status,a.status AS account_status,
                           m.membership_version,coalesce(nullif(m.member_name,''),a.display_name) AS name,
                           m.tenant_id
                    FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                    WHERE m.tenant_id=? AND a.account_type='PERSONAL'
                )
                SELECT r.id,m.account_id,m.membership_status,m.account_status,m.membership_version,m.name,
                       %s,
                       EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                          'iam:account:ver:' || m.account_id,
                          'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id)) AS guarded
                FROM unnest(?::uuid[]) r(id)
                LEFT JOIN people m ON m.id=r.id
                %s
                """.formatted(adminColumns, adminJoin), row -> {
            var id = row.getObject("id", UUID.class);
            if (!remaining.remove(id) || row.getBoolean("guarded")) throw unavailable();
            var account = row.getObject("account_id", UUID.class);
            if (account == null) {
                items.add(new Unknown(id, "UNKNOWN"));
            } else {
                items.add(new Known(id, account, row.getString("membership_status"), row.getString("account_status"),
                        row.getLong("membership_version"), row.getString("name"), row.getBoolean("effective"),
                        row.getLong("admin_version")));
            }
        }, parameters.toArray());
        if (!remaining.isEmpty()) throw unavailable();
        return new Verification(items);
    }

    record Grant(UUID membership_id, UUID account_id, UUID invitation_id) {}

    @GetMapping("/{membership}/invitation-grant")
    Grant grant(@AuthenticationPrincipal Scope scope, @PathVariable String membership, HttpServletRequest request) {
        UUID id = InternalJson.parseId(membership);
        if (id == null || request.getContentLengthLong() > 0 || request.getHeader("Transfer-Encoding") != null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return access.readEligibility(scope, () -> jdbc.query("""
                SELECT m.account_id,target.invitation_id,m.status AS membership_status,a.status AS account_status,
                       EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                          'iam:account:ver:' || m.account_id,
                          'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id)) AS guarded
                FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                LEFT JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                    AND i.tenant_id=m.tenant_id AND i.accepted_account_id=m.account_id AND i.status='ACCEPTED'
                LEFT JOIN iam_invitation_product target ON target.invitation_id=i.invitation_id
                    AND target.product_id=(SELECT id FROM iam_product WHERE product_code=?)
                WHERE m.tenant_id=? AND m.id=? AND a.account_type='PERSONAL'
                """, rows -> {
            if (!rows.next()) throw new BusinessException(ErrorCode.MEMBERSHIP_NOT_FOUND);
            if (rows.getBoolean("guarded")) throw unavailable();
            if (!"ACTIVE".equals(rows.getString("membership_status")) || !"ACTIVE".equals(rows.getString("account_status"))) {
                throw new BusinessException(ErrorCode.MEMBERSHIP_NOT_FOUND);
            }
            return new Grant(id, rows.getObject("account_id", UUID.class), rows.getObject("invitation_id", UUID.class));
        }, scope.product(), scope.tenant(), id));
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
