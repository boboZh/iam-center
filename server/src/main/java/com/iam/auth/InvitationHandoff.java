package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.iam.common.LogSanitizer;
import com.iam.product.WebEntry;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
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
    private final PortalSession portal;
    private final Clock clock;

    InvitationHandoff(StringRedisTemplate redis, TenantAuthorizationFlow authorization, JdbcTemplate jdbc,
                      PortalSession portal, Clock clock) {
        this.redis = redis;
        this.authorization = authorization;
        this.jdbc = jdbc;
        this.portal = portal;
        this.clock = clock;
    }

    enum IdentityStatus { ANONYMOUS, MATCH, MISMATCH, NO_PHONE, MEMBER_DISABLED }
    private record IdentityCheck(IdentityStatus status, String maskedPhone) {}
    record Preview(String tenant_name, String phone_masked, List<PreviewProduct> products, long expires_at,
                   IdentityStatus identity_status,
                   @JsonInclude(JsonInclude.Include.NON_NULL) String current_phone_masked) {}
    record PreviewProduct(String product_code, String product_name, boolean available) {}
    private record Entry(String url, TenantAuthorizationFlow.Client client) {}
    private record Entries(Map<UUID, Entry> available, Set<UUID> unsubscribed) {
        static Entries denied() { return new Entries(Map.of(), Set.of()); }
    }

    // 预览不返回入口地址或接续凭证。入企提交后重新检查，不沿用预览结果。
    Preview preview(InvitationFlow.Pending invitation, InvitationFlow.Visitor visitor) {
        var check = checkIdentity(invitation, visitor.identity());
        var entries = entries(invitation);
        var products = new ArrayList<PreviewProduct>();
        for (var product : invitation.products()) {
            products.add(new PreviewProduct(product.code(), product.name(), entries.available().containsKey(product.id())));
        }
        return new Preview(invitation.tenantName(), invitation.maskedPhone(), products, invitation.expiresAt(),
                check.status(), check.maskedPhone());
    }

    private IdentityCheck checkIdentity(InvitationFlow.Pending invitation, PortalSession.Identity identity) {
        if (identity == null) return new IdentityCheck(IdentityStatus.ANONYMOUS, null);
        return jdbc.query("""
                SELECT a.phone, m.status AS member_status
                FROM iam_account a
                LEFT JOIN iam_account_tenant m ON m.account_id=a.account_id AND m.tenant_id=? AND m.status<>'REMOVED'
                WHERE a.account_id=? AND a.account_token_version=? AND a.status='ACTIVE'
                """, rows -> {
            if (!rows.next()) throw new BusinessException(ErrorCode.SESSION_REVOKED);
            String phone = rows.getString("phone");
            if (phone == null) return new IdentityCheck(IdentityStatus.NO_PHONE, null);
            // 不同号码可能有相同的脱敏结果，只在服务端用完整号码比较。
            if (!phone.equals(invitation.phone())) {
                return new IdentityCheck(IdentityStatus.MISMATCH, LogSanitizer.maskPhone(phone));
            }
            boolean disabled = "DISABLED".equals(rows.getString("member_status"));
            return new IdentityCheck(disabled ? IdentityStatus.MEMBER_DISABLED : IdentityStatus.MATCH, null);
        }, invitation.tenant(), identity.account(), identity.version());
    }

    ResponseEntity<?> finish(InvitationFlow.Verified verified, InvitationAcceptance.Joined person) {
        var invitation = verified.invitation();
        var response = ResponseEntity.ok().cacheControl(CacheControl.noStore());
        var identity = verified.visitor().identity();
        if (identity == null) {
            try {
                var created = portal.create(person.account(), person.version(),
                        verified.visitor().anonymousDeadline(), PortalFlowStore.Source.INVITATION);
                response.header("Set-Cookie", created.setCookie()).header("X-CSRF-Token", created.csrfToken());
                identity = created.identity();
            } catch (BusinessException | DataAccessException | TransactionException | IllegalArgumentException
                     | IllegalStateException failure) {
                // 关系已经提交。没有登录身份时不可签发任何接续凭证。
                identity = null;
            }
        }
        var entries = identity == null ? Entries.denied() : entries(invitation);
        Set<UUID> joined = Set.of();
        if (!entries.available().isEmpty()) {
            try {
                joined = authorization.joinedProducts(identity.account(), identity.version(), invitation.id(),
                        invitation.tenant(), person.membership());
            } catch (DataAccessException | TransactionException | IllegalArgumentException | IllegalStateException failure) {
                // 入企已提交，无法复核关系时不签发任何接续凭证。
            }
        }
        var products = new ArrayList<Map<String, Object>>();
        for (var product : invitation.products()) {
            var entry = entries.available().get(product.id());
            if (entries.unsubscribed().contains(product.id())) {
                products.add(unavailable(product, ErrorCode.PRODUCT_NOT_SUBSCRIBED));
            } else if (entry == null || !joined.contains(product.id())) {
                products.add(unavailable(product, ErrorCode.ACCESS_DENIED));
            } else {
                products.add(handoff(invitation, product, identity, person.membership(), entry));
            }
        }
        return response.body(Map.of("next", "JOINED", "tenant_id", invitation.tenant(), "products", products));
    }

    private Map<String, Object> handoff(InvitationFlow.Pending invitation, InvitationFlow.Product product,
                                        PortalSession.Identity identity, UUID membership, Entry entry) {
        try {
            String context = PortalFlowStore.fresh(null).cookie();
            if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(context, identity, entry.client()),
                    invitation.id() + ":" + invitation.tenant() + ":" + membership, Duration.ofMinutes(5)))) {
                return unavailable(product, ErrorCode.ACCESS_DENIED);
            }
            return Map.of("next", "OPEN_PRODUCT", "product_code", product.code(), "product_name", product.name(),
                    "entry_url", entry.url(), "invitation_context", context);
        } catch (BusinessException failure) {
            return unavailable(product, failure.code() == ErrorCode.PRODUCT_NOT_SUBSCRIBED
                    ? ErrorCode.PRODUCT_NOT_SUBSCRIBED : ErrorCode.ACCESS_DENIED);
        } catch (DataAccessException | TransactionException | IllegalArgumentException | IllegalStateException failure) {
            return unavailable(product, ErrorCode.ACCESS_DENIED);
        }
    }

    private Entries entries(InvitationFlow.Pending invitation) {
        if (invitation.products().isEmpty()) return Entries.denied();
        var subscribed = new HashSet<UUID>();
        var configured = new HashMap<UUID, WebEntry>();
        var tenant = invitation.tenant();
        var now = Timestamp.from(clock.instant());
        try {
            jdbc.query("""
                    SELECT p.id, NOT EXISTS (SELECT FROM iam_auth_state_guard
                        WHERE state_key IN (?, ? || p.product_code)), p.default_web_client_id, p.entry_url
                    FROM iam_product p JOIN iam_tenant_subscription s ON s.product_id=p.id
                    JOIN iam_tenant t ON t.tenant_id=s.tenant_id
                    WHERE s.tenant_id=? AND p.id=ANY(?) AND p.status='ACTIVE' AND s.status='ACTIVE' AND t.status='ACTIVE'
                      AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)
                    """, row -> {
                UUID id = row.getObject(1, UUID.class);
                subscribed.add(id);
                if (row.getBoolean(2) && row.getString(3) != null) {
                    configured.put(id, new WebEntry(row.getString(3), row.getString(4)));
                }
            }, "iam:tenant:" + tenant, "iam:entitlement:" + tenant + ":", tenant,
                    new SqlArrayValue("uuid", invitation.products().stream().map(InvitationFlow.Product::id).toArray()),
                    now, now);
        } catch (DataAccessException | TransactionException failure) {
            return Entries.denied();
        }

        var unsubscribed = new HashSet<UUID>();
        var clientIds = new HashSet<String>();
        for (var product : invitation.products()) {
            if (!subscribed.contains(product.id())) unsubscribed.add(product.id());
        }
        configured.values().forEach(entry -> clientIds.add(entry.clientId()));

        Map<String, TenantAuthorizationFlow.Client> clients;
        try {
            clients = authorization.invitationClients(clientIds);
        } catch (DataAccessException | TransactionException failure) {
            return new Entries(Map.of(), unsubscribed);
        }
        var available = new HashMap<UUID, Entry>();
        configured.forEach((id, entry) -> {
            var client = clients.get(entry.clientId());
            if (client != null && id.equals(client.product())
                    && WebEntry.valid(entry.url(), client.registration().getRedirectUris())) {
                available.put(id, new Entry(entry.url(), client));
            }
        });
        return new Entries(available, unsubscribed);
    }

    private static Map<String, Object> unavailable(InvitationFlow.Product product, ErrorCode reason) {
        return Map.of("next", "UNAVAILABLE", "product_code", product.code(), "product_name", product.name(),
                "reason", reason.name());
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
        String value = redis.execute(TAKE, List.of(key(context, identity, client)));
        if (value == null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        String[] parts = value.split(":", -1);
        if (parts.length != 3) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        try {
            UUID invitation = UUID.fromString(parts[0]);
            UUID tenant = UUID.fromString(parts[1]);
            UUID membership = UUID.fromString(parts[2]);
            if (!value.equals(invitation + ":" + tenant + ":" + membership)) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
            authorization.requireInvitedMembership(identity.account(), client.product(), invitation, tenant, membership);
            return invitation;
        } catch (IllegalArgumentException malformed) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
    }
}
