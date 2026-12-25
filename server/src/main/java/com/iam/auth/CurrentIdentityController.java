package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.product.ProductService;
import com.iam.tenant.MemberService;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class CurrentIdentityController {
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final TransactionTemplate snapshot;
    private final TenantAuthorizationFlow flow;
    private final PortalFlowStore flows;
    private final PortalSession portal;
    private final AccessTokenVerifier tokens;
    private final RefreshTokenStore sessions;
    private final MemberService members;
    private final SecurityAudit audit;

    CurrentIdentityController(JdbcTemplate jdbc, Clock clock, PlatformTransactionManager manager,
                              TenantAuthorizationFlow flow, PortalFlowStore flows, PortalSession portal,
                              AccessTokenVerifier tokens, RefreshTokenStore sessions, MemberService members,
                              SecurityAudit audit) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.flow = flow;
        this.flows = flows;
        this.portal = portal;
        this.tokens = tokens;
        this.sessions = sessions;
        this.members = members;
        this.audit = audit;
        snapshot = new TransactionTemplate(manager);
        snapshot.setReadOnly(true);
        snapshot.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    record Me(UUID account_id, String display_name, boolean password_set, UUID tenant_id,
              List<TenantAuthorizationFlow.Choice> tenants) {}

    // 每次请求独立保留已核实的身份，不能用路径中的租户替代会话租户。
    private static final class AuditIdentity {
        private UUID actor;
        private UUID tenant;
    }

    private record Context(UUID account, UUID tenant, String audience, List<TenantAuthorizationFlow.Choice> choices) {
        void requireAccess(UUID requested) {
            if (choices.stream().noneMatch(choice -> choice.tenant_id().equals(requested))) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
        }
    }

    @GetMapping("/api/iam/me")
    ResponseEntity<Me> me(HttpServletRequest request) {
        return read(request, "iam_account", context -> jdbc.queryForObject("""
                SELECT display_name, password_hash IS NOT NULL AS password_set
                FROM iam_account WHERE account_id=?
                """, (row, index) -> new Me(context.account(), row.getString("display_name"),
                row.getBoolean("password_set"), context.tenant(), context.choices()), context.account()));
    }

    @GetMapping("/api/iam/tenants/{tenant_id}/membership")
    ResponseEntity<MemberService.Member> membership(HttpServletRequest request, @PathVariable("tenant_id") String value) {
        UUID tenant = tenantId(value);
        return read(request, "iam_account_tenant", context -> {
            context.requireAccess(tenant);
            return members.member(tenant, context.account());
        });
    }

    @GetMapping("/api/iam/tenants/{tenant_id}/products")
    ResponseEntity<List<ProductService.Product>> products(HttpServletRequest request, @PathVariable("tenant_id") String value) {
        UUID tenant = tenantId(value);
        return read(request, "iam_tenant_subscription", context -> {
            context.requireAccess(tenant);
            Timestamp now = Timestamp.from(clock.instant());
            var products = jdbc.query("""
                    SELECT p.id,p.product_code,p.product_name FROM iam_product p
                    JOIN iam_tenant_subscription s ON s.product_id=p.id
                    WHERE s.tenant_id=? AND p.status='ACTIVE' AND s.status='ACTIVE'
                      AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)
                    ORDER BY p.product_code
                    """, (row, i) -> new ProductService.Product(row.getObject(1, UUID.class),
                    row.getString(2), row.getString(3), ProductService.Status.ACTIVE), tenant, now, now);
            flow.requireUnguarded(products.stream().map(p -> "iam:entitlement:" + tenant + ":" + p.productCode()).toList());
            return products;
        });
    }

    private static UUID tenantId(String value) {
        try {
            UUID tenant = UUID.fromString(value);
            if (!tenant.toString().equals(value)) throw new BusinessException(ErrorCode.INVALID_REQUEST);
            return tenant;
        } catch (IllegalArgumentException malformed) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    // 会话、候选和返回内容使用同一数据库快照。浏览器附带的 Cookie 不能替代无效的 AT。
    private <T> ResponseEntity<T> read(HttpServletRequest request, String target, Function<Context, T> query) {
        var identity = new AuditIdentity();
        try {
            var headers = Collections.list(request.getHeaders(HttpHeaders.AUTHORIZATION));
            var pending = headers.isEmpty() ? flows.read(request, false, portal) : null;
            T result = snapshot.execute(status -> {
                Context context = pending == null ? bearer(headers, identity) : portalContext(pending, identity);
                var tenants = context.choices().stream().map(TenantAuthorizationFlow.Choice::tenant_id).toList();
                flow.requireAvailable(context.account(), tenants, context.audience());
                return query.apply(context);
            });
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(result);
        } catch (BusinessException rejected) {
            // 快照事务已经结束，独立审计不会占用第二条并发连接。
            if (rejected.code().status() == HttpStatus.FORBIDDEN) {
                try {
                    audit.recordRejection(request, identity.actor, identity.tenant, "READ_CURRENT_IDENTITY",
                            target, rejected.code());
                } catch (RuntimeException unavailable) {
                    org.slf4j.LoggerFactory.getLogger(getClass()).error("Current identity audit unavailable");
                }
            }
            throw rejected;
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private Context bearer(List<String> headers, AuditIdentity identity) {
        var claims = tokens.verifyBearer(headers);
        identity.actor = claims.actor();
        identity.tenant = claims.tenant();
        sessions.requireCurrentSession(claims);
        var entry = TenantAuthorizationFlow.Entry.BUSINESS;
        UUID product = null;
        if ("IAM_ADMIN".equals(claims.audience())) {
            entry = claims.tenant() == null ? TenantAuthorizationFlow.Entry.PLATFORM : TenantAuthorizationFlow.Entry.TENANT;
        } else {
            product = jdbc.queryForObject("SELECT id FROM iam_product WHERE product_code=?", UUID.class, claims.audience());
        }
        return new Context(claims.actor(), claims.tenant(), claims.audience(), flow.choices(claims.actor(), entry, product));
    }

    private Context portalContext(PortalFlowStore.Snapshot snapshot, AuditIdentity identity) {
        var pending = snapshot.pending();
        boolean confirming = "CONFIRM_TENANT".equals(pending.next());
        if (pending.account() == null || pending.version() == null || pending.source() == PortalFlowStore.Source.ANONYMOUS
                || (!confirming && !"CONTINUE".equals(pending.next())) || !clock.instant().isBefore(pending.expiresAt())) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        // 密码验证后等待租户确认时尚未创建 SSO。复用 SSO 进入确认页的请求仍需核对原会话。
        if (!confirming || pending.source() == PortalFlowStore.Source.SSO) {
            var sso = portal.readIdentity(snapshot.cookie());
            if (!sso.account().equals(pending.account()) || sso.version() != pending.version()) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
        }
        identity.actor = pending.account();
        identity.tenant = pending.tenant();
        var client = flow.request(pending.parameters());
        if (client.entry() != TenantAuthorizationFlow.Entry.BUSINESS && Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT must_change_password FROM iam_account WHERE account_id=?", Boolean.class, pending.account()))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        var selection = flow.select(pending.account(), pending.version(), client, pending.tenant());
        return new Context(pending.account(), pending.tenant(), client.audience(), selection.choices());
    }
}
