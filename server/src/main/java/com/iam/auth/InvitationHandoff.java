package com.iam.auth;

import java.net.URI;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.common.BrowserOrigin;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import org.springframework.core.env.Environment;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;

/** 接续发生在入企提交之后，入口故障不会撤销成员关系。 */
@Component
final class InvitationHandoff {
    private static final DefaultRedisScript<String> TAKE = new DefaultRedisScript<>("""
            local value = redis.call('GET', KEYS[1])
            if value then redis.call('DEL', KEYS[1]) end
            return value
            """, String.class);
    private final StringRedisTemplate redis;
    private final TenantAuthorizationFlow authorization;
    private final JdbcTemplate jdbc;
    private final Environment environment;
    private final PortalSession portal;
    private final Clock clock;

    InvitationHandoff(StringRedisTemplate redis, TenantAuthorizationFlow authorization, JdbcTemplate jdbc,
                      Environment environment, PortalSession portal, Clock clock) {
        this.redis = redis;
        this.authorization = authorization;
        this.jdbc = jdbc;
        this.environment = environment;
        this.portal = portal;
        this.clock = clock;
    }

    ResponseEntity<?> finish(InvitationFlow.Verified verified, InvitationAcceptance.Person person) {
        var invitation = verified.invitation();
        var response = ResponseEntity.ok().cacheControl(CacheControl.noStore());
        var identity = verified.visitor().identity();
        try {
            if (identity == null) {
                var created = portal.create(person.account(), person.version(),
                        verified.visitor().anonymousDeadline(), PortalFlowStore.Source.INVITATION);
                response.header("Set-Cookie", created.setCookie()).header("X-CSRF-Token", created.csrfToken());
                identity = created.identity();
            }
            if (invitation.product() == null) return joined(response, invitation);
            var now = Timestamp.from(clock.instant());
            var products = jdbc.queryForList("""
                    SELECT p.product_code FROM iam_product p JOIN iam_tenant_subscription s ON s.product_id=p.id
                    WHERE s.tenant_id=? AND p.id=? AND p.status='ACTIVE' AND s.status='ACTIVE'
                        AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)
                    """, String.class, invitation.tenant(), invitation.product(), now, now);
            if (products.isEmpty()) return unavailable(response, invitation, ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            String prefix = "iam.invitation.entries." + products.getFirst() + ".";
            String entry = environment.getRequiredProperty(prefix + "url");
            String clientId = environment.getRequiredProperty(prefix + "client-id");
            var client = authorization.client(clientId, "openid");
            if (!invitation.product().equals(client.product()) || !validEntry(entry, client)) {
                return unavailable(response, invitation, ErrorCode.ACCESS_DENIED);
            }
            authorization.select(person.account(), person.version(), client, invitation.tenant());
            String context = PortalFlowStore.fresh(null).cookie();
            if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(context, identity, client),
                    invitation.id().toString(), Duration.ofMinutes(5)))) {
                return unavailable(response, invitation, ErrorCode.ACCESS_DENIED);
            }
            return response.body(Map.of("next", "OPEN_PRODUCT", "tenant_id", invitation.tenant(),
                    "target_product_id", invitation.product(), "entry_url", entry, "invitation_context", context));
        } catch (BusinessException | DataAccessException | TransactionException | IllegalArgumentException
                 | IllegalStateException failure) {
            if (invitation.product() == null) return joined(response, invitation);
            return unavailable(response, invitation, ErrorCode.ACCESS_DENIED);
        }
    }

    private static ResponseEntity<?> joined(ResponseEntity.BodyBuilder response, InvitationFlow.Pending invitation) {
        return response.body(Map.of("next", "JOINED", "tenant_id", invitation.tenant()));
    }

    private static ResponseEntity<?> unavailable(ResponseEntity.BodyBuilder response, InvitationFlow.Pending invitation,
                                                 ErrorCode reason) {
        return response.body(Map.of("next", "UNAVAILABLE", "tenant_id", invitation.tenant(),
                "target_product_id", invitation.product(), "reason", reason.name()));
    }

    private static boolean validEntry(String entry, TenantAuthorizationFlow.Client client) {
        URI uri = URI.create(entry);
        String origin = BrowserOrigin.from(entry);
        if (origin == null || entry.contains("@") || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            return false;
        }
        String path = browserPath(uri);
        boolean sameOrigin = false;
        for (String url : client.registration().getRedirectUris()) {
            if (!origin.equals(BrowserOrigin.from(url))) continue;
            sameOrigin = true;
            URI callback = URI.create(url);
            if (callback.getRawQuery() == null && path.equals(browserPath(callback))) return false;
        }
        return sameOrigin;
    }

    // 仅比较浏览器导航目标。保留重复斜线和编码的路径分隔符，不改动 OIDC 回调白名单原文。
    private static String browserPath(URI uri) {
        String path = URI.create(uri.toASCIIString()).getRawPath();
        if (path.isEmpty()) return "/";
        String[] segments = path.substring(1).split("/", -1);
        var result = new ArrayList<String>();
        for (int i = 0; i < segments.length; i++) {
            String segment = segments[i];
            String dots = segment.replace("%2e", ".").replace("%2E", ".");
            if (".".equals(dots) || "..".equals(dots)) {
                if ("..".equals(dots) && !result.isEmpty()) result.removeLast();
                if (i == segments.length - 1) result.add("");
            } else {
                result.add(segment);
            }
        }
        return "/" + String.join("/", result);
    }

    // 每次接续使用独立键，其他标签页的常规授权不会误消费。关联号本身不能作为身份凭证。
    private static String key(String context, PortalSession.Identity identity, TenantAuthorizationFlow.Client client) {
        return "iam:portal:handoff:" + SessionDigest.hash(context + ":" + identity.hash() + ":" + identity.account()
                + ":" + client.product() + ":" + client.registration().getClientId());
    }

    UUID consume(String context, PortalSession.Identity identity, TenantAuthorizationFlow.Client client) {
        if (!context.matches("[A-Za-z0-9_-]{43}") || client.entry() != TenantAuthorizationFlow.Entry.BUSINESS) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        String invitation = redis.execute(TAKE, List.of(key(context, identity, client)));
        if (invitation == null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return UUID.fromString(invitation);
    }
}
