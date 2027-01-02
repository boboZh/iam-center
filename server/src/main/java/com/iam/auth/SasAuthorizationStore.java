package com.iam.auth;

import java.security.Principal;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** SAS JDBC 存储；授权码携带服务端上下文，独立 RT 永不进入 SAS 表。 */
@Component
final class SasAuthorizationStore implements OAuth2AuthorizationService {
    static final String CONTEXT = SasAuthorizationStore.class.getName();
    record Context(PortalSession.Identity identity, TenantAuthorizationFlow.Client client,
                   TenantAuthorizationFlow.Selection selection, UUID sid, UUID invitation) {}
    private volatile JdbcOAuth2AuthorizationService delegate;
    private final JdbcRegisteredClientRepository clients;
    private final AuthStateTransactions transactions;
    private final TenantAuthorizationFlow flow;
    private final PortalSession portal;
    private final JdbcTemplate jdbc;
    private final SecurityAudit audit;

    SasAuthorizationStore(JdbcTemplate jdbc, AuthStateTransactions transactions, TenantAuthorizationFlow flow,
                          PortalSession portal, SecurityAudit audit) {
        this.jdbc = jdbc;
        this.clients = new JdbcRegisteredClientRepository(jdbc);
        this.transactions = transactions;
        this.flow = flow;
        this.portal = portal;
        this.audit = audit;
    }

    private synchronized JdbcOAuth2AuthorizationService delegate() {
        // SAS 会探测 SQL 列类型；延迟到实际使用，确保 Flyway 已完成，也保留无数据库的工程测试。
        if (delegate == null) delegate = new JdbcOAuth2AuthorizationService(jdbc, clients);
        return delegate;
    }

    @Override public void save(OAuth2Authorization authorization) {
        if (authorization.getAttribute("sid") == null) {
            HttpServletRequest request = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                    ? attributes.getRequest() : null;
            Context context = request == null ? null : (Context) request.getAttribute(CONTEXT);
            if (context == null || authorization.getToken(OAuth2AuthorizationCode.class) == null
                    || !context.client().registration().getId().equals(authorization.getRegisteredClientId())) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
            String device = SecurityAudit.deviceInfo(request.getHeader("User-Agent"));
            audit.execute(context.identity().account(), context.selection().tenant(), "WEB_AUTHORIZE", "oauth2_authorize", () -> {
                transactions.execute(keys(context), ordered -> saveCode(authorization, context, device));
                return null;
            });
        } else {
            if (!org.springframework.transaction.support.TransactionSynchronizationManager.isActualTransactionActive()) {
                throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            }
            delegate().save(withoutRefresh(authorization));
        }
    }

    private void saveCode(OAuth2Authorization authorization, Context context, String device) {
        // 与兑换入口保持相同锁序。等待状态锁期间管理端可能已撤下回调地址。
        var client = context.client();
        var locked = jdbc.queryForList("""
                SELECT c.id FROM oauth2_registered_client c
                JOIN iam_client_metadata m ON m.registered_client_id=c.id
                WHERE c.id=? AND m.client_type='WEB' FOR SHARE OF c,m
                """, String.class, client.registration().getId());
        if (locked.size() != 1) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        OAuth2AuthorizationRequest original = authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
        var current = flow.client(client.registration().getClientId(), String.join(" ", client.scopes()));
        if (original == null || !current.registration().getRedirectUris().contains(original.getRedirectUri())) {
            throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
        }
        portal.requireCurrent(context.identity());
        var selection = flow.select(context.identity().account(), context.identity().version(), current, context.selection().tenant());
        requirePasswordReady(context.identity().account(), current);
        if (!java.util.Objects.equals(selection.tenant(), context.selection().tenant())
                || !java.util.Objects.equals(selection.membership(), context.selection().membership())) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        var builder = OAuth2Authorization.from(authorization)
                .attribute("sid", context.sid().toString()).attribute("account_id", context.identity().account().toString())
                .attribute("account_version", Long.toString(context.identity().version())).attribute("sso_hash", context.identity().hash())
                .attribute("device_info", device).attribute("tenant_fallback", context.selection().fallback());
        long sequence = portal.sequence(context.identity());
        builder.attribute("authn_seq", Long.toString(sequence));
        if (current.entry() == TenantAuthorizationFlow.Entry.BUSINESS) {
            var baseline = com.iam.infrastructure.AuthorizationBaseline.bind(jdbc, selection.tenant(),
                    selection.membership().id(), current.audience(), sequence, null);
            builder.attribute("authz_version", Long.toString(baseline.version()));
        }
        if (context.invitation() != null) {
            flow.requireInvitedMembership(context.identity().account(), current.product(), context.invitation(),
                    selection.tenant(), selection.membership().id());
            builder.attribute("join_invitation_id", context.invitation().toString());
        }
        if (selection.tenant() != null) {
            builder.attribute("tenant_id", selection.tenant().toString())
                    .attribute("membership_id", selection.membership().id().toString())
                    .attribute("membership_version", Long.toString(selection.membership().version()));
        }
        delegate().save(withoutRefresh(builder.build()));
    }

    void requirePasswordReady(UUID account, TenantAuthorizationFlow.Client client) {
        if (client.entry() != TenantAuthorizationFlow.Entry.BUSINESS
                && Boolean.TRUE.equals(jdbc.queryForObject("SELECT must_change_password FROM iam_account WHERE account_id=?", Boolean.class, account))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
    }

    private List<String> keys(Context context) {
        var keys = new java.util.ArrayList<>(List.of("iam:account:ver:" + context.identity().account()));
        UUID tenant = context.selection().tenant();
        if (tenant != null) {
            keys.add("iam:tenant:" + tenant);
            keys.add(AuthStateKey.membership(context.identity().account(), tenant, context.selection().membership().id()).value());
            if (context.client().entry() == TenantAuthorizationFlow.Entry.BUSINESS) keys.add("iam:entitlement:" + tenant + ":" + context.client().audience());
        }
        return keys;
    }

    private OAuth2Authorization withoutRefresh(OAuth2Authorization authorization) {
        var builder = OAuth2Authorization.withRegisteredClient(clients.findById(authorization.getRegisteredClientId()))
                .id(authorization.getId()).principalName(authorization.getPrincipalName())
                .authorizationGrantType(authorization.getAuthorizationGrantType()).authorizedScopes(authorization.getAuthorizedScopes())
                .attributes(attributes -> attributes.putAll(clean(authorization.getAttributes())));
        copy(authorization, builder, OAuth2AuthorizationCode.class);
        copy(authorization, builder, OAuth2AccessToken.class);
        copy(authorization, builder, OidcIdToken.class);
        return builder.build();
    }

    private static <T extends OAuth2Token> void copy(OAuth2Authorization from, OAuth2Authorization.Builder to, Class<T> type) {
        var token = from.getToken(type);
        if (token != null) to.token(token.getToken(), metadata -> metadata.putAll(clean(token.getMetadata())));
    }

    private static Map<String, Object> clean(Map<String, Object> input) {
        Map<String, Object> output = new java.util.LinkedHashMap<>();
        input.forEach((key, value) -> {
            if (!key.toLowerCase(java.util.Locale.ROOT).contains("refresh") && !(value instanceof org.springframework.security.oauth2.core.OAuth2RefreshToken)) {
                if (value instanceof Map<?, ?> nested) {
                    Map<String, Object> text = new java.util.LinkedHashMap<>();
                    nested.forEach((k, v) -> text.put(k.toString(), v));
                    output.put(key, clean(text));
                } else output.put(key, value);
            }
        });
        return output;
    }

    @Override public void remove(OAuth2Authorization authorization) { delegate().remove(authorization); }
    @Override public OAuth2Authorization findById(String id) { return delegate().findById(id); }
    @Override public OAuth2Authorization findByToken(String token, OAuth2TokenType type) { return delegate().findByToken(token, type); }
}
