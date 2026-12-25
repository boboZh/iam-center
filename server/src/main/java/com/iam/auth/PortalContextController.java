package com.iam.auth;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/** 静态 Portal 无法读取上一跳的 302 响应头。按当前 Cookie 恢复页面，不创建或续期会话。 */
@RestController
final class PortalContextController {
    static final String PATH = "/api/auth/portal-context";
    private final InvitationFlow invitations;
    private final PortalFlowStore flows;
    private final PortalSession portal;
    private final TenantAuthorizationFlow authorization;
    private final JdbcTemplate jdbc;
    private final SecurityAudit audit;

    private static final class AuditIdentity {
        UUID actor;
        UUID tenant;
    }

    PortalContextController(PortalFlowStore flows, PortalSession portal, TenantAuthorizationFlow authorization,
                            JdbcTemplate jdbc, SecurityAudit audit, InvitationFlow invitations) {
        this.invitations = invitations;
        this.flows = flows;
        this.portal = portal;
        this.authorization = authorization;
        this.jdbc = jdbc;
        this.audit = audit;
    }

    @GetMapping(PATH)
    ResponseEntity<?> context(HttpServletRequest request) {
        var identity = new AuditIdentity();
        try {
            return readContext(request, identity);
        } catch (BusinessException rejected) {
            if (rejected.code().status() == HttpStatus.FORBIDDEN) {
                try {
                    audit.recordRejection(request, identity.actor, identity.tenant, "READ_PORTAL_CONTEXT",
                            "iam_account", rejected.code());
                } catch (RuntimeException unavailable) {
                    org.slf4j.LoggerFactory.getLogger(getClass()).error("Portal context audit unavailable");
                }
            }
            throw rejected;
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private ResponseEntity<?> readContext(HttpServletRequest request, AuditIdentity identity) {
        // 必须由同源脚本显式请求，拒绝导航、外站子资源和混合凭证。
        String site = request.getHeader("Sec-Fetch-Site");
        if ((site != null && !"same-origin".equals(site)) || request.getHeader(HttpHeaders.AUTHORIZATION) != null) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        if (request.getQueryString() != null) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        if ("invitation".equals(request.getHeader("X-Portal-Page"))) return invitations.context(request);
        String cookie = PortalSession.cookie(request);
        var body = switch (String.valueOf(request.getHeader("X-Portal-Page"))) {
            case "flow" -> flowContext(request, cookie, identity);
            case "password" -> passwordContext(request, cookie, identity);
            case "logout" -> {
                portal.readIdentity(cookie);
                yield Map.of("next", "LOGOUT");
            }
            default -> throw new BusinessException(ErrorCode.INVALID_REQUEST);
        };
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header("X-CSRF-Token", PortalSession.csrf(cookie)).body(body);
    }

    private Map<String, String> flowContext(HttpServletRequest request, String cookie, AuditIdentity verified) {
        var pending = flows.read(request, false, portal).pending();
        var client = authorization.request(pending.parameters());
        String entry = client.entry().name();
        if ("LOGIN".equals(pending.next()) && pending.source() == PortalFlowStore.Source.ANONYMOUS) {
            return Map.of("entry", entry, "next", "LOGIN");
        }
        requireIdentity(pending, cookie, verified);
        if (client.entry() != TenantAuthorizationFlow.Entry.BUSINESS) {
            authorization.select(pending.account(), pending.version(), client, pending.tenant());
        }
        if ("CONTINUE".equals(pending.next())) {
            return Map.of("entry", entry, "next", "CONTINUE", "authorize", authorize(pending));
        }
        boolean confirm = "CONFIRM_TENANT".equals(pending.next()) && client.entry() == TenantAuthorizationFlow.Entry.TENANT;
        boolean change = "CHANGE_PASSWORD".equals(pending.next()) && client.entry() != TenantAuthorizationFlow.Entry.BUSINESS;
        if (confirm || change) {
            return Map.of("entry", entry, "next", pending.next());
        }
        throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
    }

    private Map<String, Object> passwordContext(HttpServletRequest request, String cookie, AuditIdentity verified) {
        PortalFlowStore.Pending pending = null;
        try {
            pending = flows.read(request, false, portal).pending();
        } catch (BusinessException missing) {
            // 自助改密允许只有 SSO 的请求。
            if (missing.code() != ErrorCode.INVALID_CREDENTIALS) throw missing;
        }
        if (pending != null && "CHANGE_PASSWORD".equals(pending.next())) {
            requireIdentity(pending, cookie, verified);
            flows.requireAdminEntry(pending);
            return Map.of("next", "CHANGE_PASSWORD", "account_type", passwordState(pending.account()).type(),
                    "authorize", authorize(pending));
        }
        var identity = portal.readIdentity(cookie);
        portal.requireLive(identity);
        verified.actor = identity.account();
        var state = passwordState(identity.account());
        if ("PERSONAL".equals(state.type())) {
            return Map.of("next", "SELF_PASSWORD", "account_type", state.type(), "password_set", state.hasPassword());
        }
        return Map.of("next", "SELF_PASSWORD", "account_type", state.type());
    }

    private record PasswordState(String type, boolean hasPassword) {}

    private PasswordState passwordState(UUID account) {
        return jdbc.queryForObject("""
                SELECT account_type, password_hash IS NOT NULL AS password_set, platform_role
                FROM iam_account WHERE account_id=?
                """, (row, index) -> {
            if ("PLATFORM_SUPER_ADMIN".equals(row.getString("platform_role"))) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
            return new PasswordState(row.getString("account_type"), row.getBoolean("password_set"));
        }, account);
    }

    private void requireIdentity(PortalFlowStore.Pending pending, String cookie, AuditIdentity verified) {
        if (pending.account() == null || pending.version() == null || pending.source() == PortalFlowStore.Source.ANONYMOUS) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        if (pending.source() == PortalFlowStore.Source.SSO || "CONTINUE".equals(pending.next())) {
            var session = portal.readIdentity(cookie);
            if (!pending.account().equals(session.account()) || pending.version() != session.version()) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            portal.requireLive(session);
        } else {
            portal.requireLiveAccount(pending.account(), pending.version());
        }
        // 仅在身份校验通过后保留服务端预会话中的上下文，供后续授权拒绝审计使用。
        verified.actor = pending.account();
        verified.tenant = pending.tenant();
    }

    // 仅恢复 SAS 原请求。回调地址仍由 SAS 校验，页面不能指定跳转目标。
    private static String authorize(PortalFlowStore.Pending pending) {
        var builder = UriComponentsBuilder.fromPath("/oauth2/authorize");
        pending.parameters().forEach((key, value) -> builder.queryParam(key, UriUtils.encode(value, StandardCharsets.UTF_8)));
        return builder.build(true).toUriString();
    }
}
