package com.iam.auth;

import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.Set;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import static com.iam.auth.WorkspaceSessions.*;

@RestController
@RequestMapping(path="/api/auth/workspace", consumes=MediaType.APPLICATION_JSON_VALUE)
class WorkspaceLoginController {
    private final PortalSession portal;
    private final WebLoginService login;
    private final WorkspaceSessions sessions;
    private final LoginSourceIp ip;
    private final AuthJson json;
    private final StringRedisTemplate redis;
    private final SmsVerificationService sms;
    private final SecurityAudit audit;
    private final Clock clock;

    WorkspaceLoginController(PortalSession portal, WebLoginService login, WorkspaceSessions sessions, LoginSourceIp ip,
                             AuthJson json, StringRedisTemplate redis, SmsVerificationService sms, SecurityAudit audit, Clock clock) {
        this.portal=portal;
        this.login=login;
        this.sessions=sessions;
        this.ip=ip;
        this.json=json;
        this.redis=redis;
        this.sms=sms;
        this.audit=audit;
        this.clock=clock;
    }

    @PostMapping("/start")
    ResponseEntity<?> start(HttpServletRequest request) {
        portal.requireOrigin(request);
        var input = json.read(request);
        if (!input.isEmpty() && !(input.size()==1 && input.path("reauthenticate").isBoolean())) throw invalid();
        if (!input.path("reauthenticate").asBoolean(false) && portal.hasCookie(request)) {
            try {
                return entered(portal.readIdentity(PortalSession.cookie(request)), null);
            } catch (BusinessException rejected) {
                if (rejected.code()!=ErrorCode.SESSION_REVOKED && rejected.code()!=ErrorCode.INVALID_CREDENTIALS) throw rejected;
            }
        }
        var raw = PortalFlowStore.fresh(null).cookie();
        var deadline = clock.instant().plusSeconds(300);
        redis.opsForValue().set(pre(raw), deadline.toString(), Duration.ofMinutes(5));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).header("Set-Cookie",cookie(PRE,raw))
                .header("X-CSRF-Token",PortalSession.csrf(raw)).body(Map.of("next","LOGIN"));
    }

    @PostMapping("/sms")
    ResponseEntity<Void> send(HttpServletRequest request) {
        String raw = pending(request);
        var input = json.read(request);
        AuthJson.fields(input,Set.of("phone"));
        sms.send(new SmsContext(SmsPurpose.LOGIN,input.path("phone").textValue(), SessionDigest.hash(raw),null));
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }

    @PostMapping("/login")
    ResponseEntity<?> authenticate(HttpServletRequest request) {
        String raw = pending(request);
        var input = json.read(request);
        boolean code = input.has("code");
        AuthJson.fields(input,Set.of("phone",code ? "code" : "password"));
        var actor = new WebLoginService.AuditIdentity();
        String deadline = redis.opsForValue().get(pre(raw));
        if (deadline==null) throw invalid();
        var created = login.workspace(input.get("phone").textValue(), code ? AuthJson.smsCode(input)
                : input.get("password").textValue(), code, SessionDigest.hash(raw), ip.resolve(request), actor,
                java.time.Instant.parse(deadline));
        if (!Boolean.TRUE.equals(redis.delete(pre(raw)))) {
            portal.retire(created.identity());
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        if (portal.hasCookie(request)) {
            String prior = SessionDigest.hash(PortalSession.cookie(request));
            portal.retire(new PortalSession.Identity(actor.actor(), created.identity().version(),prior));
        }
        audit.record(request,actor.actor(),null,"LOGIN","workspace",true,null);
        return entered(created.identity(), created.setCookie());
    }

    private ResponseEntity<?> entered(PortalSession.Identity identity, String rotated) {
        String raw = sessions.create(identity);
        var response = ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header("Set-Cookie",cookie(COOKIE,raw)).header("X-CSRF-Token",PortalSession.csrf(raw));
        if (rotated!=null) response.header("Set-Cookie",rotated);
        return response.body(Map.of("next","WORKSPACE"));
    }

    private String pending(HttpServletRequest request) {
        portal.requireOrigin(request);
        String raw = value(request,PRE);
        portal.requireCsrf(request,raw);
        if (!Boolean.TRUE.equals(redis.hasKey(pre(raw)))) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        return raw;
    }

    private static String pre(String raw) { return "iam:workspace:pre:" + SessionDigest.hash(raw); }
    private static BusinessException invalid() { return new BusinessException(ErrorCode.INVALID_REQUEST); }
    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<?> unavailable(HttpServletRequest request) {
        return ResponseEntity.status(503).cacheControl(CacheControl.noStore()).body(new com.iam.common.ApiError(
                "AUTH_STATE_UNAVAILABLE", ErrorCode.AUTH_STATE_UNAVAILABLE.message(),
                com.iam.common.GlobalExceptionHandler.requestId(request),null,null));
    }
}
