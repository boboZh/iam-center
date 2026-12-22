package com.iam.token;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Set;

import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.oidc.OidcProviderConfiguration;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class DiscoverySecurity {
    private static final String JWKS = "/.well-known/jwks.json";
    private static final String DISCOVERY = "/.well-known/openid-configuration";

    @Bean
    @Order(3)
    SecurityFilterChain discovery(HttpSecurity http, JdbcTemplate jdbc, @Value("${iam.issuer:}") String issuer,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        var settings = AuthorizationServerSettings.builder().jwkSetEndpoint(JWKS);
        if (!issuer.isBlank()) {
            URI uri = URI.create(issuer);
            if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                    || uri.getQuery() != null || uri.getFragment() != null) {
                throw new IllegalStateException("IAM_ISSUER 须为固定 HTTPS 地址");
            }
            settings.issuer(issuer);
        }

        // 只匹配两个公开 GET。授权和兑换须等登录流程及会话校验接入后再开放。
        var endpoints = new OrRequestMatcher(new AntPathRequestMatcher(JWKS, "GET"),
                new AntPathRequestMatcher(DISCOVERY, "GET"));
        return http.securityMatcher(endpoints)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .with(OAuth2AuthorizationServerConfigurer.authorizationServer(), sas -> sas
                        .registeredClientRepository(new JdbcRegisteredClientRepository(jdbc))
                        .authorizationServerSettings(settings.build())
                        .oidc(oidc -> oidc.providerConfigurationEndpoint(config ->
                                config.providerConfigurationCustomizer(DiscoverySecurity::metadata))))
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override
                    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                                    FilterChain chain) throws ServletException, IOException {
                        try {
                            if (!issuer.isBlank()) {
                                chain.doFilter(request, response);
                                return;
                            }
                        } catch (IllegalStateException failure) {
                            // SAS 将密钥源读取异常包装为 IllegalStateException。
                            if (response.isCommitted()) {
                                throw failure;
                            }
                        }
                        request.setAttribute(ApiError.class.getName(), MediaType.APPLICATION_JSON);
                        errors.resolveException(request, response, null,
                                new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE));
                    }
                }, SecurityContextHolderFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().denyAll())
                .build();
    }

    private static void metadata(OidcProviderConfiguration.Builder builder) {
        builder.claims(claims -> {
            claims.keySet().retainAll(Set.of("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri",
                    "response_types_supported", "subject_types_supported", "id_token_signing_alg_values_supported",
                    "code_challenge_methods_supported"));
            claims.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic"));
            claims.put("grant_types_supported", List.of("authorization_code", "refresh_token"));
        });
    }
}
