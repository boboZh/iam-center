package com.iam.token;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.iam.token.SessionAuthority.Session;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

/** 沿用 POC 的 SAS 授权属性。只从服务端 sid 对应的会话及当前授权推导 AT。 */
@Component
final class AccessTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {
    private final SessionAuthority authority;
    private final Clock clock;
    private final String issuer;

    AccessTokenCustomizer(SessionAuthority authority, Clock clock, @Value("${iam.issuer:}") String issuer) {
        this.authority = authority;
        this.clock = clock;
        this.issuer = issuer;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        boolean access = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
        if (!access && !"id_token".equals(context.getTokenType().getValue())) {
            return;
        }
        var authorization = context.getAuthorization();
        var client = context.getRegisteredClient();
        if (issuer.isBlank() || authorization == null || !client.getId().equals(authorization.getRegisteredClientId())
                || !authorization.getPrincipalName().equals(context.getPrincipal().getName())
                || !(authorization.getAttribute("sid") instanceof String sid)) {
            throw invalidGrant();
        }
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        boolean refresh = access && AuthorizationGrantType.REFRESH_TOKEN.equals(context.getAuthorizationGrantType());
        Session session = authority.loadForIssuance(sid, client.getClientId(), now, refresh);
        if (!client.getId().equals(session.registration()) || !authorization.getPrincipalName().equals(session.principal())) {
            throw invalidGrant();
        }
        if (!Objects.equals(session.tenant(), authorization.getAttribute("tenant_id"))) {
            throw invalidGrant();
        }
        if ("WEB".equals(session.clientType())) {
            Set<String> scopes = "IAM_ADMIN".equals(session.audience())
                    ? Set.of("openid", session.tenant() == null ? "platform" : "tenant") : Set.of("openid");
            if (!scopes.equals(authorization.getAuthorizedScopes()) || !scopes.equals(context.getAuthorizedScopes())) {
                throw invalidGrant();
            }
        } else if (!access) {
            throw invalidGrant();
        }

        context.getJwsHeader().algorithm(SignatureAlgorithm.RS256);
        var claims = context.getClaims();
        if (!access) {
            // 保留 SAS 的客户端受众、nonce 和 OIDC 会话字段。
            claims.issuer(issuer).subject(session.account()).issuedAt(now)
                    .expiresAt(now.plus(KeyRotationService.TOKEN_LIFETIME));
            return;
        }
        Instant expiry = session.deadline().truncatedTo(ChronoUnit.SECONDS);
        Instant signingTime = clock.instant();
        session.requireValidAt(signingTime, refresh);
        if (!expiry.isAfter(signingTime)) {
            throw invalidGrant();
        }
        claims.claims(values -> values.clear());
        claims.issuer(issuer).subject(session.account()).audience(List.of(session.audience()))
                .issuedAt(now).expiresAt(expiry).id(UUID.randomUUID().toString())
                .claim("sid", sid).claim("client_id", client.getClientId()).claim("client_type", session.clientType())
                .claim("account_token_version", session.accountVersion());
        if (session.tenant() != null) {
            claims.claim("tenant_id", session.tenant()).claim("tenant_version", session.tenantVersion())
                    .claim("membership_version", session.memberVersion());
        }
        if (session.entitlementVersion() != null) {
            claims.claim("entitlement_version", session.entitlementVersion())
                    .claim("authz_version", session.authzVersion())
                    .claim("membership_id", session.membership().toString());
        }
    }

    private static OAuth2AuthenticationException invalidGrant() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
