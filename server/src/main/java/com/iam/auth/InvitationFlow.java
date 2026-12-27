package com.iam.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer;
import com.iam.common.SessionDigest;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
final class InvitationFlow {
    private static final Duration ANONYMOUS_TTL = Duration.ofMinutes(5);
    private final PortalSession portal;
    private final JdbcTemplate jdbc;
    private final StringRedisTemplate redis;
    private final Clock clock;
    private final SmsPhoneVerifyProvider verifier;

    InvitationFlow(PortalSession portal, JdbcTemplate jdbc, StringRedisTemplate redis, Clock clock,
                   SmsPhoneVerifyProvider verifier) {
        this.portal = portal;
        this.jdbc = jdbc;
        this.redis = redis;
        this.clock = clock;
        this.verifier = verifier;
    }

    record Product(UUID id, String code, String name) {}
    record Pending(UUID id, UUID tenant, String phone, String tenantName, long expiresAt, List<Product> products) {
        String maskedPhone() { return LogSanitizer.maskPhone(phone); }
        @Override public String toString() { return "Invitation[" + id + "]"; }
    }
    record Visitor(String hash, PortalSession.Identity identity, Instant anonymousDeadline) {
        @Override public String toString() { return "Visitor[REDACTED]"; }
    }
    record Verified(Pending invitation, Visitor visitor) {}

    private static String key(String hash) { return "iam:portal:invitation:" + hash; }

    // 邀请从独立链接进入，无须伪造业务 OIDC 请求。不能把当前登录身份静默降级为匿名。
    ResponseEntity<?> context(HttpServletRequest request) {
        var response = ResponseEntity.ok().cacheControl(CacheControl.noStore());
        if (portal.hasCookie(request)) {
            String cookie = PortalSession.cookie(request);
            try {
                var visitor = visitor(cookie);
                return response.header("X-CSRF-Token", PortalSession.csrf(cookie))
                        .body(Map.of("next", visitor.identity() == null ? "ANONYMOUS" : "SIGNED_IN"));
            } catch (BusinessException invalid) {
                if (invalid.code() != ErrorCode.SESSION_REVOKED) throw invalid;
            }
        }
        var created = PortalFlowStore.fresh(null);
        // 过期键限制入口读取。固定截止时间还要带到建会话的账号锁内复核。
        Instant deadline = clock.instant().plus(ANONYMOUS_TTL);
        if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(SessionDigest.hash(created.cookie())),
                deadline.toString(), ANONYMOUS_TTL))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        return response.header("Set-Cookie", created.setCookie()).header("X-CSRF-Token", created.csrfToken())
                .body(Map.of("next", "ANONYMOUS"));
    }

    Visitor visitor(HttpServletRequest request) {
        String cookie = PortalSession.cookie(request);
        portal.requireCsrf(request, cookie);
        return visitor(cookie);
    }

    private Visitor visitor(String cookie) {
        String hash = SessionDigest.hash(cookie);
        String stored = redis.opsForValue().get(key(hash));
        if (stored != null) {
            try {
                Instant deadline = Instant.parse(stored);
                if (!clock.instant().isBefore(deadline)) throw new BusinessException(ErrorCode.SESSION_REVOKED);
                return new Visitor(hash, null, deadline);
            } catch (DateTimeParseException invalid) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
        }
        var identity = portal.readIdentity(cookie);
        portal.requireLive(identity);
        return new Visitor(hash, identity, null);
    }

    Pending lookup(String token, boolean accepting) {
        return jdbc.query("""
                SELECT i.invitation_id,i.tenant_id,i.phone,i.status,i.expires_at,t.tenant_name,
                       p.id,p.product_code,p.product_name
                FROM iam_tenant_invitation i JOIN iam_tenant t USING(tenant_id)
                LEFT JOIN iam_invitation_product target ON target.invitation_id=i.invitation_id
                LEFT JOIN iam_product p ON p.id=target.product_id
                WHERE i.token_hash=? ORDER BY target.position
                """, row -> {
            if (!row.next()) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            var deadline = row.getTimestamp("expires_at").toInstant();
            if (accepting && "ACCEPTED".equals(row.getString("status"))) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            if (!"PENDING".equals(row.getString("status")) || !clock.instant().isBefore(deadline)) {
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            UUID id = row.getObject("invitation_id", UUID.class);
            UUID tenant = row.getObject("tenant_id", UUID.class);
            String phone = row.getString("phone");
            String name = row.getString("tenant_name");
            var products = new ArrayList<Product>();
            do {
                UUID product = row.getObject("id", UUID.class);
                if (product != null) products.add(new Product(product, row.getString("product_code"), row.getString("product_name")));
            } while (row.next());
            return new Pending(id, tenant, phone, name, deadline.getEpochSecond(), List.copyOf(products));
        }, SessionDigest.hash(token));
    }

    SmsContext sms(Visitor visitor, Pending invitation) {
        if (visitor.identity() != null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return new SmsContext(SmsPurpose.ACCEPT_INVITATION, invitation.phone(), visitor.hash(), invitation.id());
    }

    Verified verify(Visitor visitor, Pending invitation, String code) {
        if (visitor.identity() == null) {
            if (code == null) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            verifier.verify(sms(visitor, invitation), code);
        } else if (!Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_account WHERE account_id=? AND account_type='PERSONAL'
                    AND phone=? AND account_token_version=? AND status='ACTIVE')
                """, Boolean.class, visitor.identity().account(), invitation.phone(), visitor.identity().version()))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        return new Verified(invitation, visitor);
    }
}
