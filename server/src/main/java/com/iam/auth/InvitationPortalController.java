package com.iam.auth;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import com.iam.common.LogSanitizer.SensitiveAction;
import com.iam.infrastructure.RedisRateLimiter;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.TransactionException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class InvitationPortalController {
    private final AuthJson json;
    private final ContentNegotiationManager negotiation;
    private final InvitationFlow flow;
    private final InvitationAcceptance acceptance;
    private final InvitationHandoff handoff;
    private final SecurityAudit audit;
    private final LoginSourceIp source;
    private final RedisRateLimiter limiter;
    private final LoginAlerts alerts;
    private final ConfigurableEnvironment environment;

    InvitationPortalController(AuthJson json, InvitationFlow flow, InvitationAcceptance acceptance,
            InvitationHandoff handoff, SecurityAudit audit, LoginSourceIp source, RedisRateLimiter limiter,
            LoginAlerts alerts, ConfigurableEnvironment environment, ContentNegotiationManager negotiation) {
        this.negotiation = negotiation;
        this.json = json;
        this.flow = flow;
        this.acceptance = acceptance;
        this.handoff = handoff;
        this.audit = audit;
        this.source = source;
        this.limiter = limiter;
        this.alerts = alerts;
        this.environment = environment;
    }

    @PostMapping(path = "/api/invitations/preview", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<InvitationHandoff.Preview> preview(HttpServletRequest request) {
        try {
            var body = json.read(request);
            AuthJson.fields(body, Set.of("invitation_token"));
            var visitor = flow.visitor(request);
            var invitation = flow.lookup(body.get("invitation_token").textValue(), false);
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(handoff.preview(invitation, visitor));
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    @PostMapping(path = "/api/invitations/accept", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> accept(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        var request = web.getRequest();
        InternalJson.prepareResponse(negotiation, web, web.getResponse());
        try {
            var body = json.read(request);
            if (!body.path("confirm").isBoolean() || !body.path("confirm").booleanValue()
                    || !body.path("invitation_token").isTextual() || body.get("invitation_token").textValue().isEmpty()
                    || body.size() != (body.has("code") ? 3 : 2)) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            String code = body.has("code") ? AuthJson.smsCode(body) : null;
            var visitor = flow.visitor(request);
            limit(request, visitor);
            var invitation = flow.lookup(body.get("invitation_token").textValue(), true);
            InvitationFlow.Verified verified;
            InvitationAcceptance.Joined person;
            try {
                verified = flow.verify(visitor, invitation, code);
                person = acceptance.accept(verified);
            } catch (BusinessException rejected) {
                record(request, invitation, visitor.identity() == null ? null : visitor.identity().account(), rejected.code());
                throw rejected;
            } catch (DataAccessException | TransactionException unavailable) {
                record(request, invitation, null, ErrorCode.AUTH_STATE_UNAVAILABLE);
                throw unavailable;
            }
            record(request, invitation, person.account(), null);
            return handoff.finish(verified, person);
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    // 验码和入企分别审计。已记录 SMS_VERIFY 时入口过滤器不会补写业务拒绝。
    private void record(HttpServletRequest request, InvitationFlow.Pending invitation, UUID actor, ErrorCode reason) {
        try {
            if (reason == null) {
                audit.record(request, actor, invitation.tenant(), "INVITATION_ACCEPT", invitation.id().toString(), true, null);
            } else {
                audit.recordRejection(request, actor, invitation.tenant(), "INVITATION_ACCEPT", invitation.id().toString(), reason);
            }
        } catch (RuntimeException unavailable) {
            org.slf4j.LoggerFactory.getLogger(getClass()).error("Invitation audit unavailable");
        }
    }

    private void limit(HttpServletRequest request, InvitationFlow.Visitor visitor) {
        String ip = AuthDigest.hmac(environment, "iam:invitation:ip:" + source.resolve(request));
        try {
            limiter.check(60, new RedisRateLimiter.Limit("invitation:ip:" + ip, 120),
                    new RedisRateLimiter.Limit("invitation:flow:" + visitor.hash(), 20));
        } catch (BusinessException failure) {
            if (failure.code() == ErrorCode.RATE_LIMITED) {
                alerts.rejected(SensitiveAction.INVITATION_WRITE, List.of(ip, visitor.hash()));
            }
            throw failure;
        }
    }
}
