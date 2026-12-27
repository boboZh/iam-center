package com.iam.token;

import java.util.HashMap;
import java.util.Set;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.stereotype.Component;

/** SAS 负责 Basic 认证。定制的 RT 存储负责消费及整条 sid 的原子撤销。 */
@Component
public final class RefreshTokenRotationAuthenticationProvider implements AuthenticationProvider {
    private final RefreshTokenStore store;

    public RefreshTokenRotationAuthenticationProvider(RefreshTokenStore store) {
        this.store = store;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        var request = (OAuth2RefreshTokenAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken principal)
                || !principal.isAuthenticated() || principal.getRegisteredClient() == null
                || !ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(principal.getClientAuthenticationMethod())) {
            throw reject("invalid_client", ErrorCode.INVALID_CREDENTIALS);
        }
        var client = principal.getRegisteredClient();
        if (!client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN)) {
            throw reject("unauthorized_client", ErrorCode.ACCESS_DENIED);
        }
        if (!request.getScopes().isEmpty() || !request.getAdditionalParameters().isEmpty()) {
            throw reject("invalid_request", ErrorCode.INVALID_REQUEST);
        }
        RefreshTokenStore.Tokens tokens;
        try {
            tokens = store.rotate(request.getRefreshToken(), client, "WEB");
        } catch (BusinessException failure) {
            if (failure.code() == ErrorCode.AUTH_STATE_UNAVAILABLE) {
                throw failure;
            }
            throw error("invalid_grant", failure.code());
        }
        var jwt = tokens.accessToken();
        var fields = new HashMap<String, Object>();
        String tenant = jwt.getClaimAsString("tenant_id");
        if (tenant != null) {
            fields.put("tenant_id", tenant);
        }
        if (!jwt.getAudience().equals(java.util.List.of("IAM_ADMIN"))) {
            fields.put("tenant_fallback", false);
            fields.put("membership_id", jwt.getClaimAsString("membership_id"));
            fields.put("membership_version", jwt.getClaim("membership_version"));
        }
        var access = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(),
                jwt.getIssuedAt(), jwt.getExpiresAt(), Set.of());
        return new OAuth2AccessTokenAuthenticationToken(client, principal, access, tokens.refreshToken(), fields);
    }

    private OAuth2AuthenticationException reject(String oauthError, ErrorCode reason) {
        return error(oauthError, store.auditedRejection(reason).code());
    }

    private static OAuth2AuthenticationException error(String error, ErrorCode code) {
        return new OAuth2AuthenticationException(new OAuth2Error(error, code.name(), null));
    }

    @Override
    public boolean supports(Class<?> type) {
        return OAuth2RefreshTokenAuthenticationToken.class.isAssignableFrom(type);
    }
}
