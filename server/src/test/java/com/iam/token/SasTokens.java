package com.iam.token;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;

final class SasTokens {
    private SasTokens() {}

    static Jwt generate(JwtGenerator generator, RegisteredClient client, String principal, UUID sid,
                        UUID tenant, Set<String> scopes) {
        return generate(generator, client, principal, sid, tenant, scopes, OAuth2TokenType.ACCESS_TOKEN);
    }

    static Jwt generate(JwtGenerator generator, RegisteredClient client, String principal, UUID sid,
                        UUID tenant, Set<String> scopes, OAuth2TokenType type) {
        var grant = client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                ? AuthorizationGrantType.AUTHORIZATION_CODE : client.getAuthorizationGrantTypes().iterator().next();
        var authorization = OAuth2Authorization.withRegisteredClient(client)
                .principalName(principal).authorizedScopes(scopes)
                .authorizationGrantType(grant)
                .attribute("sid", sid.toString());
        if ("id_token".equals(type.getValue())) {
            var request = OAuth2AuthorizationRequest.authorizationCode()
                    .authorizationUri("https://iam.test/oauth2/authorize").clientId(client.getClientId())
                    .additionalParameters(Map.of("nonce", "login-nonce")).build();
            authorization.attribute(OAuth2AuthorizationRequest.class.getName(), request);
        }
        if (tenant != null) {
            authorization.attribute("tenant_id", tenant.toString());
        }
        var context = DefaultOAuth2TokenContext.builder()
                .authorizationServerContext(new AuthorizationServerContext() {
                    public String getIssuer() { return "https://iam.test"; }
                    public AuthorizationServerSettings getAuthorizationServerSettings() {
                        return AuthorizationServerSettings.builder().issuer(getIssuer()).build();
                    }
                })
                .registeredClient(client).authorization(authorization.build())
                .principal(UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()))
                .tokenType(type).authorizedScopes(scopes)
                .authorizationGrantType(grant).build();
        return generator.generate(context);
    }
}
