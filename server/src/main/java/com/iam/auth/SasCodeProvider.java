package com.iam.auth;

import java.security.Principal;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.token.RefreshTokenStore;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/** SAS 已完成 Basic 与 PKCE 验证；授权码消费和独立会话创建共用一个数据库事务。 */
@Component
final class SasCodeProvider implements AuthenticationProvider {
    private final SasAuthorizationStore authorizations;
    private final RefreshTokenStore sessions;
    private final TenantAuthorizationFlow flow;
    private final PortalSession portal;
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final JwtGenerator idTokens;
    private final SecurityAudit audit;

    SasCodeProvider(SasAuthorizationStore authorizations, RefreshTokenStore sessions, TenantAuthorizationFlow flow,
                    PortalSession portal, JdbcTemplate jdbc, Clock clock, JwtEncoder encoder,
                    OAuth2TokenCustomizer<JwtEncodingContext> customizer, SecurityAudit audit) {
        this.authorizations = authorizations;
        this.sessions = sessions;
        this.flow = flow;
        this.portal = portal;
        this.jdbc = jdbc;
        this.clock = clock;
        this.idTokens = new JwtGenerator(encoder);
        this.idTokens.setJwtCustomizer(customizer);
        this.audit = audit;
    }

    private static long sequence(OAuth2Authorization saved, String key) {
        String raw = saved.getAttribute(key);
        if (raw == null || !raw.matches("[1-9][0-9]{0,18}")) throw oauth("invalid_grant", ErrorCode.SESSION_REVOKED);
        return Long.parseLong(raw);
    }

    @Override public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2AuthorizationCodeAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken principal) || !principal.isAuthenticated()
                || principal.getRegisteredClient() == null
                || !ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(principal.getClientAuthenticationMethod())) {
            throw oauth("invalid_client", ErrorCode.INVALID_CREDENTIALS);
        }
        var client = principal.getRegisteredClient();
        OAuth2Authorization saved = authorizations.findByToken(request.getCode(), new OAuth2TokenType("code"));
        if (saved == null || !client.getId().equals(saved.getRegisteredClientId())) throw oauth("invalid_grant", ErrorCode.INVALID_CREDENTIALS);
        UUID account = UUID.fromString(saved.getAttribute("account_id"));
        long version = Long.parseLong(saved.getAttribute("account_version"));
        String tenantId = saved.getAttribute("tenant_id");
        UUID tenant = tenantId == null ? null : UUID.fromString(tenantId);
        UUID sid = UUID.fromString(saved.getAttribute("sid"));
        TenantAuthorizationFlow.Client context;
        try { context = flow.client(client.getClientId(), String.join(" ", saved.getAuthorizedScopes())); }
        catch (BusinessException denied) {
            if (denied.code() == ErrorCode.AUTH_STATE_UNAVAILABLE) throw denied;
            throw oauth("unauthorized_client", denied.code());
        }
        var membership = codeMembership(saved, tenant);
        Map<String, Object> fields = new HashMap<>();
        try {
            var tokens = audit.execute(account, tenant, "WEB_EXCHANGE", sid.toString(), () -> sessions.createWeb(
                    new RefreshTokenStore.NewSession(sid, account, version, tenant, membership, context.audience(), client, "WEB",
                            saved.getAuthorizedScopes(), null, sequence(saved, "authn_seq"),
                            context.product() == null ? null : sequence(saved, "authz_version")), saved.getAttribute("device_info"), () -> {
                        jdbc.query("SELECT id FROM oauth2_authorization WHERE id=? FOR UPDATE", row -> {}, saved.getId());
                        var current = authorizations.findById(saved.getId());
                        var code = current == null ? null : current.getToken(OAuth2AuthorizationCode.class);
                        OAuth2AuthorizationRequest original = current == null ? null : current.getAttribute(OAuth2AuthorizationRequest.class.getName());
                        if (code == null || code.isInvalidated() || !code.getToken().getExpiresAt().isAfter(clock.instant())
                                || !request.getCode().equals(code.getToken().getTokenValue()) || original == null
                                || !original.getRedirectUri().equals(request.getRedirectUri())
                                || !request.getAdditionalParameters().keySet().equals(java.util.Set.of("code_verifier"))) {
                            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
                        }
                        // Basic 认证的客户端快照可能早于管理端替换回调。此处已持有客户端共享锁。
                        var registered = flow.client(client.getClientId(), String.join(" ", saved.getAuthorizedScopes()));
                        if (!registered.registration().getRedirectUris().contains(request.getRedirectUri())) {
                            throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
                        }
                        String invitation = current.getAttribute("join_invitation_id");
                        if (invitation != null) {
                            if (membership == null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                            flow.requireInvitedMembership(account, registered.product(), UUID.fromString(invitation),
                                    tenant, membership.id());
                        }
                        var selection = flow.select(account, version, registered, tenant);
                        if (!java.util.Objects.equals(membership, codeMembership(current, tenant))
                                || !java.util.Objects.equals(membership, selection.membership())) {
                            throw new BusinessException(ErrorCode.ACCESS_DENIED);
                        }
                        authorizations.requirePasswordReady(account, context);
                        portal.requireCurrent(new PortalSession.Identity(account, version, saved.getAttribute("sso_hash")));
                    }, jwt -> {
                        var tokenContext = DefaultOAuth2TokenContext.builder()
                                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                                .registeredClient(client).principal((Authentication) saved.getAttribute(Principal.class.getName()))
                                .authorization(saved).authorizedScopes(saved.getAuthorizedScopes())
                                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizationGrant(request)
                                .tokenType(new OAuth2TokenType("id_token")).build();
                        var idJwt = idTokens.generate(tokenContext);
                        if (idJwt == null || !jwt.getExpiresAt().isAfter(clock.instant())) throw new BusinessException(ErrorCode.SESSION_REVOKED);
                        var id = new OidcIdToken(idJwt.getTokenValue(), idJwt.getIssuedAt(), idJwt.getExpiresAt(), idJwt.getClaims());
                        var access = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(), jwt.getIssuedAt(),
                                jwt.getExpiresAt(), saved.getAuthorizedScopes());
                        var builder = OAuth2Authorization.from(saved).invalidate(saved.getToken(OAuth2AuthorizationCode.class).getToken())
                                .accessToken(access).token(id, metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, id.getClaims()));
                        authorizations.save(builder.build());
                        fields.put("id_token", id.getTokenValue());
                    }));
            if (tenant != null) fields.put("tenant_id", tenant.toString());
            if (context.entry() == TenantAuthorizationFlow.Entry.BUSINESS) {
                fields.put("tenant_fallback", Boolean.TRUE.equals(saved.getAttribute("tenant_fallback")));
                fields.put("membership_id", membership.id().toString());
                fields.put("membership_version", membership.version());
            }
            var jwt = tokens.accessToken();
            var access = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), saved.getAuthorizedScopes());
            return new OAuth2AccessTokenAuthenticationToken(client, principal, access, tokens.refreshToken(), fields);
        } catch (BusinessException rejected) {
            if (rejected.code() == ErrorCode.AUTH_STATE_UNAVAILABLE) throw rejected;
            throw oauth("invalid_grant", rejected.code());
        }
    }

    private static RefreshTokenStore.Membership codeMembership(OAuth2Authorization code, UUID tenant) {
        if (tenant == null) return null;
        if (code.getAttribute("membership_id") instanceof String id
                && code.getAttribute("membership_version") instanceof String version) {
            try {
                UUID membership = UUID.fromString(id);
                if (membership.toString().equals(id)) {
                    return new RefreshTokenStore.Membership(membership, Long.parseLong(version));
                }
            } catch (IllegalArgumentException invalid) {
                // 不从当前成员行补齐旧码或损坏的属性。
            }
        }
        throw oauth("invalid_grant", ErrorCode.INVALID_CREDENTIALS);
    }

    static OAuth2AuthenticationException oauth(String error, ErrorCode reason) {
        return new OAuth2AuthenticationException(new OAuth2Error(error, reason.name(), null));
    }
    @Override public boolean supports(Class<?> type) { return OAuth2AuthorizationCodeAuthenticationToken.class.isAssignableFrom(type); }
}
