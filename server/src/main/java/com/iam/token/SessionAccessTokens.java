package com.iam.token;

import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.stereotype.Component;

/** 在会话事务内复用 SAS 签发链。临时授权对象不含 RT。 */
@Component
final class SessionAccessTokens {
    private final JwtGenerator generator;
    private final AuthorizationServerContext server;

    SessionAccessTokens(JwtEncoder encoder, AccessTokenCustomizer customizer, @Value("${iam.issuer:}") String issuer) {
        generator = new JwtGenerator(encoder);
        generator.setJwtCustomizer(customizer);
        server = new AuthorizationServerContext() {
            public String getIssuer() { return issuer; }
            public AuthorizationServerSettings getAuthorizationServerSettings() {
                return AuthorizationServerSettings.builder().issuer(issuer).build();
            }
        };
    }

    Jwt issue(RegisteredClient client, String principal, UUID sid, UUID tenant, Set<String> scopes,
              AuthorizationGrantType grant) {
        var authorization = OAuth2Authorization.withRegisteredClient(client)
                .principalName(principal).authorizedScopes(scopes).authorizationGrantType(grant)
                .attribute("sid", sid.toString());
        if (tenant != null) {
            authorization.attribute("tenant_id", tenant.toString());
        }
        var context = DefaultOAuth2TokenContext.builder().authorizationServerContext(server)
                .registeredClient(client).authorization(authorization.build())
                .principal(UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()))
                .tokenType(OAuth2TokenType.ACCESS_TOKEN).authorizedScopes(scopes)
                .authorizationGrantType(grant).build();
        return generator.generate(context);
    }
}
