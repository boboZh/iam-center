package com.iam.auth;

import java.util.Collections;
import java.util.Set;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class SwitchTenantController {
    private final AccessTokenVerifier tokens;
    private final RefreshTokenStore sessions;
    private final SecurityAudit audit;
    private final AuthJson json;

    SwitchTenantController(AccessTokenVerifier tokens, RefreshTokenStore sessions, SecurityAudit audit, AuthJson json) {
        this.tokens = tokens;
        this.sessions = sessions;
        this.audit = audit;
        this.json = json;
    }

    @PostMapping(path = "/api/auth/switch-tenant", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<BusinessTokens> switchTenant(HttpServletRequest request) {
        try {
            var source = tokens.verifyBearer(Collections.list(request.getHeaders(HttpHeaders.AUTHORIZATION)));
            UUID target = target(request);
            var issued = audit.execute(source.actor(), source.tenant(), "SWITCH_TENANT", target.toString(), () -> {
                try {
                    return sessions.switchTenant(source, target);
                } catch (DataAccessException | TransactionException | JwtEncodingException unavailable) {
                    throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                }
            });
            return BusinessTokens.response(issued, false);
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private UUID target(HttpServletRequest request) {
        var body = json.read(request);
        AuthJson.fields(body, Set.of("target_tenant_id"));
        String value = body.get("target_tenant_id").textValue();
        try {
            UUID target = UUID.fromString(value);
            if (!target.toString().equals(value)) throw new BusinessException(ErrorCode.INVALID_REQUEST);
            return target;
        } catch (IllegalArgumentException malformed) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }
}
