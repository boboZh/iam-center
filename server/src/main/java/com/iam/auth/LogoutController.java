package com.iam.auth;

import java.util.Collections;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class LogoutController {
    static final String PATH = "/api/auth/logout";
    static final String ALL = "/api/auth/logout-all";
    private final RefreshTokenStore sessions;
    private final AccessTokenVerifier tokens;
    private final PortalSession portal;
    private final SecurityAudit audit;

    LogoutController(RefreshTokenStore sessions, AccessTokenVerifier tokens, PortalSession portal, SecurityAudit audit) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.portal = portal;
        this.audit = audit;
    }

    @PostMapping(PATH)
    ResponseEntity<Void> logout(HttpServletRequest request) {
        return execute(request, false);
    }

    @PostMapping(ALL)
    ResponseEntity<Void> logoutAll(HttpServletRequest request) {
        return execute(request, true);
    }

    private ResponseEntity<Void> execute(HttpServletRequest request, boolean all) {
        request.setAttribute(ApiError.class.getName(), MediaType.APPLICATION_JSON);
        UUID actor = null;
        UUID tenant = null;
        String target = "iam_refresh_session";
        boolean success = false;
        try {
            var response = ResponseEntity.noContent();
            var headers = Collections.list(request.getHeaders(HttpHeaders.AUTHORIZATION));
            if (headers.isEmpty()) {
                target = "iam_sso_session";
                var identity = portal.authenticate(request);
                actor = identity.account();
                if (all) {
                    portal.logoutAll(identity);
                } else {
                    portal.logout(identity);
                }
                response.header(HttpHeaders.SET_COOKIE, PortalSession.CLEAR);
            } else {
                if (headers.size() != 1 || !headers.getFirst().startsWith("Bearer ")) {
                    throw new BusinessException(ErrorCode.INVALID_TOKEN);
                }
                var claims = tokens.verifyForAudit(headers.getFirst().substring(7));
                actor = claims.actor();
                tenant = claims.tenant();
                target = claims.sid().toString();
                if (all) {
                    // 同时携带两种凭证时，清理 Cookie 仍须同源、通过 CSRF 且属于目标账号。
                    if (portal.hasCookie(request)) {
                        if (!actor.equals(portal.authenticate(request).account())) {
                            throw new BusinessException(ErrorCode.ACCESS_DENIED);
                        }
                        response.header(HttpHeaders.SET_COOKIE, PortalSession.CLEAR);
                    }
                    sessions.logoutAll(claims);
                } else {
                    sessions.logout(claims);
                }
            }
            success = true;
            return response.build();
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        } finally {
            try {
                audit.record(request, actor, tenant, all ? "LOGOUT_ALL" : "LOGOUT",
                        all && actor != null ? actor.toString() : target, success, null);
            } catch (DataAccessException | TransactionException unavailable) {
                // 已提交的撤销不能重试。
                org.slf4j.LoggerFactory.getLogger(LogoutController.class).error("Logout audit unavailable");
            }
        }
    }
}
