package com.iam.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.token.RefreshTokenRotationAuthenticationProvider;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.Globals;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.web.OAuth2AuthorizationEndpointFilter;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;
import org.springframework.transaction.TransactionException;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class WebSasSecurity {
    private final SecurityAudit audit;
    private final MvcRequestMatcher tokenEndpoint;

    WebSasSecurity(SecurityAudit audit, HandlerMappingIntrospector mappings) {
        this.audit = audit;
        this.tokenEndpoint = new MvcRequestMatcher(mappings, "/oauth2/token");
    }

    @Bean @Order(6)
    SecurityFilterChain webSas(HttpSecurity http, JdbcTemplate jdbc, SasAuthorizationStore authorizations,
            SasCodeProvider codeProvider, RefreshTokenRotationAuthenticationProvider refreshProvider,
            PortalSession portal, PortalFlowStore pending, TenantAuthorizationFlow flow, Clock clock, ObjectMapper json,
            InvitationHandoff invitations,
            @Value("${iam.issuer:}") String issuer,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        var sas = OAuth2AuthorizationServerConfigurer.authorizationServer();
        // SSO 只由 PortalSession 持久化。SAS 的 OIDC 默认策略即使在 STATELESS 下
        // 也会显式创建 HttpSession 并将其登记到进程内的 SessionRegistry。
        sas.withObjectPostProcessor(new ObjectPostProcessor<OAuth2AuthorizationEndpointFilter>() {
            @Override
            public <T extends OAuth2AuthorizationEndpointFilter> T postProcess(T filter) {
                filter.setSessionAuthenticationStrategy(new NullAuthenticatedSessionStrategy());
                return filter;
            }
        });
        AuthenticationFailureHandler tokenFailure = (request, response, failure) ->
                oauthError(request, response, ((OAuth2AuthenticationException) failure).getError(), json);
        var settings = AuthorizationServerSettings.builder().issuer(issuer.isBlank() ? "https://unconfigured.invalid" : issuer)
                .jwkSetEndpoint("/.well-known/jwks.json").build();
        return http.securityMatcher("/oauth2/authorize", "/oauth2/token")
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.disable()).csrf(c -> c.disable())
                .with(sas, server -> server.registeredClientRepository(new JdbcRegisteredClientRepository(jdbc))
                        .authorizationService(authorizations).authorizationServerSettings(settings)
                        .oidc(oidc -> {})
                        .clientAuthentication(client -> client.errorResponseHandler(tokenFailure))
                        .authorizationEndpoint(endpoint -> endpoint.errorResponseHandler(this::authorizationFailure)
                                .authenticationProviders(providers -> providers.forEach(provider -> {
                            if (provider instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider code) {
                                code.setAuthorizationConsentRequired(context -> false);
                                code.setAuthorizationCodeGenerator(context -> {
                                    byte[] bytes = new byte[32];
                                    new java.security.SecureRandom().nextBytes(bytes);
                                    var now = clock.instant();
                                    return new OAuth2AuthorizationCode(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes), now, now.plusSeconds(300));
                                });
                            }
                        })))
                        .tokenEndpoint(endpoint -> endpoint.authenticationProviders(providers -> {
                            providers.removeIf(p -> p instanceof OAuth2AuthorizationCodeAuthenticationProvider || p instanceof OAuth2RefreshTokenAuthenticationProvider);
                            providers.add(0, codeProvider);
                            providers.add(0, refreshProvider);
                        }).errorResponseHandler(tokenFailure)
                                .accessTokenResponseHandler((request, response, authentication) -> {
                                    var token = (OAuth2AccessTokenAuthenticationToken) authentication;
                                    Map<String, Object> body = new LinkedHashMap<>(token.getAdditionalParameters());
                                    body.put("access_token", token.getAccessToken().getTokenValue());
                                    body.put("refresh_token", token.getRefreshToken().getTokenValue());
                                    body.put("token_type", "Bearer");
                                    // 与 JWT 一致，以签发时刻和实际截止的 Unix 秒计算有效期。
                                    var access = token.getAccessToken();
                                    body.put("expires_in", access.getExpiresAt().getEpochSecond() - access.getIssuedAt().getEpochSecond());
                                    if (!token.getAccessToken().getScopes().isEmpty()) body.put("scope", String.join(" ", token.getAccessToken().getScopes()));
                                    write(response, 200, body, json);
                                })))
                .addFilterAfter(new OncePerRequestFilter() {
                    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                            throws ServletException, IOException {
                        UUID actor = null;
                        UUID tenant = null;
                        try {
                            if (issuer.isBlank()) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                            if (tokenEndpoint.matches(request)) {
                                tokenRequest(request);
                            } else {
                                if (!"GET".equals(request.getMethod())) throw new BusinessException(ErrorCode.INVALID_REQUEST);
                                Map<String, String> parameters = new LinkedHashMap<>();
                                request.getParameterMap().forEach((key, values) -> {
                                    if (values.length != 1) throw new BusinessException(ErrorCode.INVALID_REQUEST);
                                    parameters.put(key, values[0]);
                                });
                                // Tomcat 可能跳过解码失败的邀请参数，不能因此按普通登录选择租户。
                                if (Boolean.TRUE.equals(request.getAttribute(Globals.PARAMETER_PARSE_FAILED_ATTR))) {
                                    throw new BusinessException(ErrorCode.INVALID_REQUEST);
                                }
                                String handoff = parameters.remove("invitation_context");
                                var client = flow.request(parameters);
                                PortalFlowStore.Pending saved = null;
                                if (handoff == null && portal.hasCookie(request)) {
                                    try {
                                        var found = pending.read(request, false, portal).pending();
                                        if (found.parameters().equals(parameters)) saved = found;
                                    } catch (BusinessException unavailable) {
                                        if (unavailable.code() != ErrorCode.INVALID_CREDENTIALS) throw unavailable;
                                    }
                                }
                                if (saved != null && !"CONTINUE".equals(saved.next())) {
                                    redirect(response, issuer, page(saved.next()));
                                    return;
                                }
                                PortalSession.Identity identity = null;
                                if (portal.hasCookie(request)) {
                                    try { identity = portal.reuse(request, client.entry()); }
                                    catch (BusinessException expired) {
                                        if (expired.code() != ErrorCode.INVALID_CREDENTIALS && expired.code() != ErrorCode.SESSION_REVOKED) throw expired;
                                    }
                                }
                                if (identity == null) {
                                    if (handoff != null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                                    var created = pending.start(parameters);
                                    response.addHeader("Set-Cookie", created.setCookie());
                                    response.setHeader("X-CSRF-Token", created.csrfToken());
                                    redirect(response, issuer, "login");
                                    return;
                                }
                                actor = identity.account();
                                UUID selected = client.entry() == TenantAuthorizationFlow.Entry.TENANT && saved != null ? saved.tenant() : null;
                                UUID invitation = null;
                                if (handoff != null) {
                                    invitation = invitations.consume(handoff, identity, client);
                                    selected = flow.invitedTenant(identity.account(), client.product(), invitation);
                                }
                                var selection = flow.select(identity.account(), identity.version(), client, selected);
                                tenant = selection.tenant();
                                if (client.entry() == TenantAuthorizationFlow.Entry.BUSINESS
                                        && com.iam.infrastructure.AuthorizationBaseline.needsLogin(jdbc, identity.hash(),
                                                tenant, selection.membership().id(), client.product())) {
                                    // 选定首选企业后才核验门槛，不能借其他可用企业绕过重登。
                                    if (invitation != null) throw new BusinessException(ErrorCode.SESSION_REVOKED);
                                    var fresh = pending.start(parameters);
                                    portal.retire(identity);
                                    response.addHeader("Set-Cookie", fresh.setCookie());
                                    response.setHeader("X-CSRF-Token", fresh.csrfToken());
                                    redirect(response, issuer, "login");
                                    return;
                                }
                                boolean change = client.entry() != TenantAuthorizationFlow.Entry.BUSINESS && Boolean.TRUE.equals(
                                        jdbc.queryForObject("SELECT must_change_password FROM iam_account WHERE account_id=?", Boolean.class, identity.account()));
                                if (change) {
                                    if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT platform_role='PLATFORM_SUPER_ADMIN' FROM iam_account WHERE account_id=?", Boolean.class, identity.account()))) {
                                        throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
                                    }
                                    String next = "CHANGE_PASSWORD";
                                    pending.attach(PortalSession.cookie(request), new PortalFlowStore.Pending(parameters, identity.account(), identity.version(),
                                            next, selection.tenant(), selection.fallback(), clock.instant().plusSeconds(300), PortalFlowStore.Source.SSO));
                                    redirect(response, issuer, page(next));
                                    return;
                                }
                                String principal = jdbc.queryForObject("SELECT coalesce(username,phone) FROM iam_account WHERE account_id=?", String.class, identity.account());
                                SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(principal, null, java.util.List.of()));
                                request.setAttribute(SasAuthorizationStore.CONTEXT, new SasAuthorizationStore.Context(
                                        identity, client, selection, UUID.randomUUID(), invitation));
                                request = authorizationRequest(request, parameters);
                            }
                            chain.doFilter(request, response);
                        } catch (OAuth2AuthenticationException rejected) {
                            oauthError(request, response, rejected.getError(), json);
                        } catch (BusinessException rejected) {
                            auditFailure(request, actor, tenant, rejected.code());
                            // 入口和签码事务都可能发现会话已失效。授权页统一拒绝，审计保留原原因。
                            var failure = rejected.code() == ErrorCode.SESSION_REVOKED && !tokenEndpoint.matches(request)
                                    ? new BusinessException(ErrorCode.ACCESS_DENIED) : rejected;
                            errors.resolveException(request, response, null, failure);
                        } catch (DataAccessException | TransactionException unavailable) {
                            auditFailure(request, actor, tenant, ErrorCode.AUTH_STATE_UNAVAILABLE);
                            errors.resolveException(request, response, null, new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE));
                        }
                    }
                }, SecurityContextHolderFilter.class)
                .authorizeHttpRequests(a -> a.anyRequest().permitAll()).build();
    }

    private static HttpServletRequest authorizationRequest(HttpServletRequest request, Map<String, String> parameters) {
        // SAS 1.4 用原始查询串中是否出现明文参数名来筛选 Servlet 已解码的参数。
        // 仅向 SAS 提供已通过白名单和唯一性检查的 GET 查询，保留原始参数值。
        var builder = UriComponentsBuilder.newInstance();
        parameters.forEach((name, value) -> builder.queryParam(name, UriUtils.encode(value, StandardCharsets.UTF_8)));
        String query = builder.build(true).getQuery();
        return new HttpServletRequestWrapper(request) {
            @Override public String getQueryString() { return query; }
        };
    }

    private void authorizationFailure(HttpServletRequest request, HttpServletResponse response,
                                      AuthenticationException failure) throws IOException {
        var context = (SasAuthorizationStore.Context) request.getAttribute(SasAuthorizationStore.CONTEXT);
        auditFailure(request, context == null ? null : context.identity().account(),
                context == null ? null : context.selection().tenant(), ErrorCode.INVALID_REQUEST);
        response.setHeader("Cache-Control", "no-store");
        // 仅在 SAS 也已确认回调地址时跳转，绝不直接使用浏览器给出的地址。
        if (context != null && failure instanceof OAuth2AuthorizationCodeRequestAuthenticationException rejected) {
            var authorization = rejected.getAuthorizationCodeRequestAuthentication();
            if (authorization != null && authorization.getRedirectUri() != null
                    && context.client().registration().getRedirectUris().contains(authorization.getRedirectUri())
                    && authorization.getRedirectUri().equals(request.getParameter("redirect_uri"))) {
                String redirect = UriComponentsBuilder.fromUriString(authorization.getRedirectUri())
                        .queryParam("error", rejected.getError().getErrorCode())
                        .queryParam("state", UriUtils.encode(request.getParameter("state"), StandardCharsets.UTF_8))
                        .build(true).toUriString();
                response.sendRedirect(redirect);
                return;
            }
        }
        throw new BusinessException(ErrorCode.INVALID_REQUEST);
    }

    private static String page(String next) {
        return switch (next) { case "CHANGE_PASSWORD" -> "change-password"; case "CONFIRM_TENANT" -> "select-tenant"; default -> "login"; };
    }
    private static void redirect(HttpServletResponse response, String issuer, String page) {
        response.setStatus(302);
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Location", issuer.replaceAll("/$", "") + "/" + page);
    }
    private static void tokenRequest(HttpServletRequest request) {
        var authorization = java.util.Collections.list(request.getHeaders("Authorization"));
        if (authorization.size() != 1 || !authorization.getFirst().regionMatches(true, 0, "Basic ", 0, 6)) {
            throw SasCodeProvider.oauth("invalid_client", ErrorCode.INVALID_CREDENTIALS);
        }
        boolean form = false;
        if (request.getContentType() != null) {
            try {
                form = MediaType.APPLICATION_FORM_URLENCODED.isCompatibleWith(MediaType.parseMediaType(request.getContentType()));
            } catch (InvalidMediaTypeException malformed) {
                throw SasCodeProvider.oauth("invalid_request", ErrorCode.INVALID_REQUEST);
            }
        }
        if (!"POST".equals(request.getMethod()) || request.getQueryString() != null || !form) {
            throw SasCodeProvider.oauth("invalid_request", ErrorCode.INVALID_REQUEST);
        }
        String grant = request.getParameter("grant_type");
        Set<String> fields;
        if ("authorization_code".equals(grant)) fields = Set.of("grant_type", "code", "redirect_uri", "code_verifier");
        else if ("refresh_token".equals(grant)) fields = Set.of("grant_type", "refresh_token");
        else throw SasCodeProvider.oauth("unsupported_grant_type", ErrorCode.INVALID_REQUEST);
        if (!request.getParameterMap().keySet().equals(fields) || request.getParameterMap().values().stream().anyMatch(v -> v.length != 1 || v[0].isBlank())) {
            throw SasCodeProvider.oauth("invalid_request", ErrorCode.INVALID_REQUEST);
        }
        if ("authorization_code".equals(grant) && !request.getParameter("code_verifier").matches("[A-Za-z0-9._~-]{43,128}")) {
            throw SasCodeProvider.oauth("invalid_grant", ErrorCode.INVALID_PKCE);
        }
    }

    private void auditFailure(HttpServletRequest request, UUID actor, UUID tenant, ErrorCode code) {
        // 写出 JSON 可能立即提交响应。先补记尚未由 WEB_EXCHANGE / REFRESH 审计的拒绝。
        if (audit.recorded(request)) return;
        try {
            if (tokenEndpoint.matches(request)) {
                audit.recordRejection(request, null, null, "WEB_TOKEN", "oauth2_token", code);
            } else {
                // 只使用已复核的 SSO 身份和已授权的租户，忽略请求中的身份与凭证。
                audit.recordRejection(request, actor, tenant, "WEB_AUTHORIZE", "oauth2_authorize", code);
            }
        } catch (RuntimeException unavailable) {
            org.slf4j.LoggerFactory.getLogger(WebSasSecurity.class).error("OAuth rejection audit unavailable");
        }
    }

    private void oauthError(HttpServletRequest request, HttpServletResponse response, OAuth2Error error, ObjectMapper json) throws IOException {
        ErrorCode code;
        try { code = ErrorCode.valueOf(error.getDescription()); }
        catch (IllegalArgumentException | NullPointerException noStableCode) {
            code = error.getDescription() != null && error.getDescription().contains("code_verifier") ? ErrorCode.INVALID_PKCE
                    : "invalid_client".equals(error.getErrorCode()) ? ErrorCode.INVALID_CREDENTIALS : ErrorCode.INVALID_REQUEST;
        }
        boolean client = "invalid_client".equals(error.getErrorCode());
        auditFailure(request, null, null, code);
        if (client) response.setHeader("WWW-Authenticate", "Basic");
        write(response, client ? 401 : 400, Map.of("error", error.getErrorCode(), "code", code.name()), json);
    }
    private static void write(HttpServletResponse response, int status, Map<String, Object> body, ObjectMapper json) throws IOException {
        response.setStatus(status);
        response.setHeader("Cache-Control", "no-store");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        json.writeValue(response.getOutputStream(), body);
    }
}
