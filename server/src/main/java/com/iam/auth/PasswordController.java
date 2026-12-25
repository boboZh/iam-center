package com.iam.auth;

import java.time.Clock;
import java.util.Collections;
import java.util.Set;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.RedisRateLimiter;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class PasswordController {
    private static final Logger log = LoggerFactory.getLogger(PasswordController.class);
    private final PortalSession portal;
    private final PortalFlowStore flows;
    private final AccountAccessService accounts;
    private final AccessTokenVerifier tokens;
    private final RefreshTokenStore refresh;
    private final RedisRateLimiter limits;
    private final LoginFailures failures;
    private final Clock clock;
    private final SecurityAudit audit;
    private final AuthJson json;
    private final SmsPhoneVerifyProvider sms;

    PasswordController(PortalSession portal, PortalFlowStore flows, AccountAccessService accounts,
                       AccessTokenVerifier tokens, RefreshTokenStore refresh, RedisRateLimiter limits,
                       LoginFailures failures, Clock clock, SecurityAudit audit, AuthJson json,
                       SmsPhoneVerifyProvider sms) {
        this.sms = sms;
        this.portal = portal;
        this.flows = flows;
        this.accounts = accounts;
        this.tokens = tokens;
        this.refresh = refresh;
        this.limits = limits;
        this.failures = failures;
        this.clock = clock;
        this.audit = audit;
        this.json = json;
    }

    @PostMapping(path = "/api/auth/change-password", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> change(HttpServletRequest request) {
        return execute(request, "CHANGE_PASSWORD", verified -> {
            var body = json.read(request);
            AuthJson.fields(body, Set.of("old_password", "new_password"));
            String oldPassword = body.get("old_password").textValue();
            String newPassword = body.get("new_password").textValue();
            var headers = Collections.list(request.getHeaders(HttpHeaders.AUTHORIZATION));
            if (!headers.isEmpty()) {
                if (headers.size() != 1 || !headers.getFirst().regionMatches(true, 0, "Bearer ", 0, 7)) {
                    throw new BusinessException(ErrorCode.INVALID_TOKEN);
                }
                var claims = tokens.verifyForAudit(headers.getFirst().substring(7));
                UUID actor = claims.actor();
                verified.actor = actor;
                if (portal.hasCookie(request)) {
                    var cookie = portal.authenticate(request);
                    if (!actor.equals(cookie.account())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                }
                refresh.requireCurrentSession(claims);
                limit(actor);
                refresh.changePassword(claims, oldPassword, newPassword);
            } else {
                PortalFlowStore.Snapshot pending = null;
                try { pending = flows.read(request, true, portal); }
                catch (BusinessException missing) {
                    if (missing.code() != ErrorCode.INVALID_CREDENTIALS) throw missing;
                }
                if (pending != null && "CHANGE_PASSWORD".equals(pending.pending().next())) {
                    var saved = pending.pending();
                    if (saved.account() == null || saved.version() == null) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
                    UUID actor = saved.account();
                    verified.actor = actor;
                    var sso = checkPendingSource(pending);
                    flows.requireAdminEntry(saved);
                    requireUnexpired(saved);
                    limit(actor);
                    accounts.changePassword(actor, saved.version(), oldPassword, newPassword, () -> {
                        // 已持有账号状态锁，只复核原 SSO 行。锁等待也可能跨过预会话截止时间。
                        if (sso != null) portal.requireCurrent(sso);
                        requireUnexpired(saved);
                    });
                } else {
                    var identity = portal.authenticate(request);
                    UUID actor = identity.account();
                    verified.actor = actor;
                    portal.requireLive(identity);
                    limit(actor);
                    portal.changePassword(identity, oldPassword, newPassword);
                }
            }
        });
    }

    @PostMapping(path = "/api/auth/password/set", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> set(HttpServletRequest request) {
        return execute(request, "SET_PASSWORD", verified -> {
            var body = json.read(request);
            AuthJson.fields(body, Set.of("code", "new_password"));
            String code = AuthJson.smsCode(body);
            var session = portal.authenticate(request);
            portal.requireLive(session);
            verified.actor = session.account();
            var phone = accounts.firstPasswordPhone(session.account(), session.version());
            limit(session.account());
            var context = new SmsContext(SmsPurpose.SET_PASSWORD, phone, session.hash(), null);
            String number = sms.verify(context, code);
            accounts.setFirstPassword(session.account(), session.version(), number, body.get("new_password").textValue(),
                    () -> portal.requireCurrent(session));
        });
    }

    @PostMapping(path = "/api/auth/password/reset-by-sms", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<Void> reset(HttpServletRequest request) {
        return execute(request, "RESET_PASSWORD", verified -> {
            var body = json.read(request);
            AuthJson.fields(body, Set.of("phone", "code", "new_password"));
            var snapshot = flows.read(request, true, portal);
            flows.businessLoginClient(snapshot);
            var context = new SmsContext(SmsPurpose.RESET_PASSWORD, body.get("phone").textValue(),
                    SessionDigest.hash(snapshot.cookie()), null);
            String number = sms.verify(context, AuthJson.smsCode(body));
            var owner = accounts.passwordOwner(number);
            verified.actor = owner.id();
            limit(owner.id());
            accounts.resetPersonalPassword(owner, number, body.get("new_password").textValue(),
                    () -> requireUnexpired(snapshot.pending()));
        });
    }

    private static final class AuditIdentity {
        private UUID actor;
    }

    private ResponseEntity<Void> execute(HttpServletRequest request, String action,
                                         java.util.function.Consumer<AuditIdentity> operation) {
        var verified = new AuditIdentity();
        boolean success = false;
        ErrorCode reason = null;
        try {
            operation.accept(verified);
            success = true;
            var response = ResponseEntity.noContent().header(HttpHeaders.CACHE_CONTROL, "no-store");
            if (portal.hasCookie(request)) response.header(HttpHeaders.SET_COOKIE, PortalSession.CLEAR);
            return response.build();
        } catch (BusinessException rejected) {
            reason = rejected.code();
            throw rejected;
        } catch (DataAccessException | TransactionException unavailable) {
            reason = ErrorCode.AUTH_STATE_UNAVAILABLE;
            throw new BusinessException(reason);
        } finally {
            try {
                if (reason != null) {
                    audit.recordRejection(request, verified.actor, null, action, "iam_account", reason);
                } else {
                    audit.record(request, verified.actor, null, action, "iam_account", success, null);
                }
            } catch (RuntimeException unavailable) {
                log.error("Password change audit unavailable");
            }
        }
    }

    private PortalSession.Identity checkPendingSource(PortalFlowStore.Snapshot snapshot) {
        var saved = snapshot.pending();
        if (saved.source() == PortalFlowStore.Source.PASSWORD) {
            portal.requireLiveAccount(saved.account(), saved.version());
            return null;
        }
        if (saved.source() != PortalFlowStore.Source.SSO) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        var sso = new PortalSession.Identity(saved.account(), saved.version(), SessionDigest.hash(snapshot.cookie()));
        portal.requireLive(sso);
        return sso;
    }

    private void requireUnexpired(PortalFlowStore.Pending saved) {
        if (!clock.instant().isBefore(saved.expiresAt())) throw new BusinessException(ErrorCode.SESSION_REVOKED);
    }

    private void limit(UUID actor) {
        try {
            limits.check(60, new RedisRateLimiter.Limit("change-password:" + actor, 10));
        } catch (BusinessException rejected) {
            if (rejected.code() == ErrorCode.RATE_LIMITED) {
                try {
                    failures.passwordChangeRejected(actor);
                } catch (RuntimeException unavailable) {
                    // 主体摘要或告警依赖不可用时，仍原样返回限流异常和 Retry-After。
                    log.error("Password change alert unavailable");
                }
            }
            throw rejected;
        }
    }
}
