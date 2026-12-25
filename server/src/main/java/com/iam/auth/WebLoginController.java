package com.iam.auth;

import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.BiFunction;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.TransactionException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
final class WebLoginController {
    private final PortalFlowStore flows;
    private final PortalSession portal;
    private final WebLoginService login;
    private final LoginSourceIp sourceIp;
    private final SecurityAudit audit;
    private final AuthJson json;
    private final ContentNegotiationManager negotiation;

    WebLoginController(PortalFlowStore flows, PortalSession portal, WebLoginService login, SecurityAudit audit,
                       AuthJson json, ContentNegotiationManager negotiation, LoginSourceIp sourceIp) {
        this.flows = flows;
        this.portal = portal;
        this.login = login;
        this.sourceIp = sourceIp;
        this.audit = audit;
        this.json = json;
        this.negotiation = negotiation;
    }

    @PostMapping(path = "/api/auth/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> login(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        var request = web.getRequest();
        return execute(web, "LOGIN", (body, identity) -> {
            var snapshot = flows.read(request, true, portal);
            AuthJson.fields(body, Set.of("identifier", "password"));
            return login.loginByPassword(snapshot, body.get("identifier").textValue(), body.get("password").textValue(),
                    sourceIp.resolve(request), identity);
        }, false);
    }

    @PostMapping(path = "/api/auth/login/sms", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> loginBySms(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        var request = web.getRequest();
        return execute(web, "LOGIN", (body, identity) -> {
            var snapshot = flows.read(request, true, portal);
            AuthJson.fields(body, Set.of("phone", "code"));
            return login.loginBySms(snapshot, body.get("phone").textValue(), AuthJson.smsCode(body),
                    sourceIp.resolve(request), identity);
        }, false);
    }

    @PostMapping(path = "/api/auth/confirm-tenant", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> confirm(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        return execute(web, "CONFIRM_TENANT", (body, identity) -> {
            var snapshot = flows.read(web.getRequest(), true, portal);
            AuthJson.fields(body, Set.of("tenant_id"));
            UUID tenant;
            try {
                String raw = body.get("tenant_id").textValue();
                tenant = UUID.fromString(raw);
                if (!tenant.toString().equals(raw)) throw new IllegalArgumentException();
            } catch (IllegalArgumentException malformed) { throw new BusinessException(ErrorCode.INVALID_REQUEST); }
            return login.confirm(snapshot, tenant, identity);
        }, true);
    }

    private ResponseEntity<?> execute(ServletWebRequest web, String action,
            BiFunction<JsonNode, WebLoginService.AuditIdentity, WebLoginService.Result> work, boolean empty)
            throws HttpMediaTypeNotAcceptableException {
        var request = web.getRequest();
        var identity = new WebLoginService.AuditIdentity();
        WebLoginService.Result result = null;
        ErrorCode reason = null;
        try {
            var body = json.read(request);
            // 登录会轮换预会话并可能创建 SSO，必须在写入前确认响应可用。确认租户只返回 204。
            if (!empty) InternalJson.prepareResponse(negotiation, web, web.getResponse());
            result = work.apply(body, identity);
            var response = ResponseEntity.status(empty ? 204 : 200).header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .header(HttpHeaders.SET_COOKIE, result.created().setCookie())
                    .header("X-CSRF-Token", result.created().csrfToken());
            if (empty) return response.build();
            return response.contentType(MediaType.APPLICATION_JSON).body("CONFIRM_TENANT".equals(result.pending().next())
                    ? Map.of("next", result.pending().next(), "tenants", result.choices()) : Map.of("next", result.pending().next()));
        } catch (HttpMediaTypeNotAcceptableException rejected) {
            reason = ErrorCode.INVALID_REQUEST;
            throw rejected;
        } catch (BusinessException rejected) {
            reason = rejected.code();
            throw rejected;
        } catch (DataAccessException | TransactionException unavailable) {
            reason = ErrorCode.AUTH_STATE_UNAVAILABLE;
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        } finally {
            try {
                if (reason != null) {
                    audit.recordRejection(request, identity.actor(), null, action, "iam_account", reason);
                } else {
                    var saved = result == null ? null : result.pending();
                    audit.record(request, identity.actor(), saved == null ? null : saved.tenant(),
                            action, "iam_account", saved != null, null);
                }
            } catch (RuntimeException unavailable) {
                org.slf4j.LoggerFactory.getLogger(getClass()).error("Login audit unavailable");
            }
        }
    }

}
