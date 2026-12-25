package com.iam.auth;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

/** 短时授权预会话与 SSO 分开存储；所有实例共享，认证后原子替换浏览器标识。 */
@Component
final class PortalFlowStore {
    private static final Duration TTL = Duration.ofMinutes(5);
    private static final DefaultRedisScript<Long> ROTATE = new DefaultRedisScript<>("""
            if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
            if redis.call('EXISTS',KEYS[2]) == 1 then return 0 end
            local ttl=redis.call('PTTL',KEYS[1])
            if ttl<=0 then return 0 end
            redis.call('SET',KEYS[2],ARGV[2],'PX',ttl)
            redis.call('DEL',KEYS[1])
            return 1
            """, Long.class);
    private final StringRedisTemplate redis;
    private final ObjectMapper json;
    private final TenantAuthorizationFlow flow;
    private final java.time.Clock clock;

    PortalFlowStore(StringRedisTemplate redis, ObjectMapper json, TenantAuthorizationFlow flow, java.time.Clock clock) {
        this.redis = redis;
        this.json = json;
        this.flow = flow;
        this.clock = clock;
    }

    // 原 SSO 上附带的步骤不构成新的密码认证。
    enum Source { ANONYMOUS, PASSWORD, SMS_CODE, SSO, INVITATION }

    record Pending(Map<String, String> parameters, UUID account, Long version, String next, UUID tenant, boolean fallback,
                   java.time.Instant expiresAt, Source source) {
        @Override public String toString() { return "PortalFlow[REDACTED]"; }
    }
    record Snapshot(String cookie, String encoded, Pending pending) {
        @Override public String toString() { return "PortalFlow.Snapshot[REDACTED]"; }
    }

    PortalSession.Created start(Map<String, String> parameters) {
        flow.request(parameters);
        var created = fresh(null);
        var pending = new Pending(Map.copyOf(parameters), null, null, "LOGIN", null, false, clock.instant().plus(TTL), Source.ANONYMOUS);
        if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(created.cookie()), encode(pending), TTL))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        return created;
    }

    Snapshot read(HttpServletRequest request, boolean write, PortalSession portal) {
        String cookie = PortalSession.cookie(request);
        if (write) portal.requireCsrf(request, cookie);
        String encoded = redis.opsForValue().get(key(cookie));
        if (encoded == null) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        try {
            Pending pending = json.readValue(encoded, Pending.class);
            if (pending.source() == null || pending.expiresAt() == null || !clock.instant().isBefore(pending.expiresAt())) {
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            // 短信登录只可能进入业务授权，不能作为管理确认或强制改密的来源。
            if (pending.source() == Source.SMS_CODE && !"CONTINUE".equals(pending.next())) {
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            return new Snapshot(cookie, encoded, pending);
        } catch (JsonProcessingException invalid) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    TenantAuthorizationFlow.Client loginClient(Snapshot snapshot) {
        var saved = snapshot.pending();
        if (!"LOGIN".equals(saved.next()) || saved.source() != PortalFlowStore.Source.ANONYMOUS) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        return flow.request(saved.parameters());
    }

    TenantAuthorizationFlow.Client businessLoginClient(Snapshot snapshot) {
        var client = loginClient(snapshot);
        if (client.entry() != TenantAuthorizationFlow.Entry.BUSINESS) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        return client;
    }

    /** 升级前个人账号也可能留有管理预会话，不能据此继续管理流程。 */
    void requireAdminEntry(Pending pending) {
        var client = flow.request(pending.parameters());
        if (client.entry() == TenantAuthorizationFlow.Entry.BUSINESS) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        flow.select(pending.account(), pending.version(), client, pending.tenant());
    }

    void rotate(Snapshot old, PortalSession.Created created, Pending pending) {
        if (!Long.valueOf(1).equals(redis.execute(ROTATE, List.of(key(old.cookie()), key(created.cookie())),
                old.encoded(), encode(pending)))) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
    }

    void attach(String cookie, Pending pending) {
        redis.opsForValue().set(key(cookie), encode(pending), TTL);
    }

    void update(Snapshot snapshot, Pending pending) {
        var script = new DefaultRedisScript<Long>("""
                if redis.call('GET',KEYS[1]) ~= ARGV[1] then return 0 end
                local ttl=redis.call('PTTL',KEYS[1])
                if ttl<=0 then return 0 end
                redis.call('SET',KEYS[1],ARGV[2],'PX',ttl)
                return 1
                """, Long.class);
        if (!Long.valueOf(1).equals(redis.execute(script, List.of(key(snapshot.cookie())), snapshot.encoded(), encode(pending)))) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
    }

    private String encode(Pending pending) {
        try { return json.writeValueAsString(pending); }
        catch (JsonProcessingException invalid) { throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE); }
    }

    static PortalSession.Created fresh(PortalSession.Identity identity) {
        byte[] bytes = new byte[32];
        new java.security.SecureRandom().nextBytes(bytes);
        return new PortalSession.Created(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes), identity);
    }

    private static String key(String cookie) { return "iam:portal:flow:" + SessionDigest.hash(cookie); }
}
