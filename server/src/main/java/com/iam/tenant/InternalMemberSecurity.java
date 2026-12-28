package com.iam.tenant;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.ApiError;
import com.iam.common.InternalJson;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.tenant.WechatServiceAccess.Operation;
import com.iam.token.AuthStateLookup;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.transaction.TransactionException;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class InternalMemberSecurity {
    static final String RELATIONS = "/internal/iam/tenants/{tenant}/memberships";
    static final String PATH = "/internal/iam/tenants/{tenant}/members";

    @Bean
    @Order(2)
    SecurityFilterChain internalMembers(HttpSecurity http, MemberServiceIdentity identities, MemberReadAccess access,
            AuthStateLookup lookup, WechatServiceAccess wechat, SecurityAudit audit,
            @Qualifier("mvcHandlerMappingIntrospector") HandlerMappingIntrospector mappings,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        var search = new MvcRequestMatcher(mappings, PATH);
        var batch = new MvcRequestMatcher(mappings, PATH + "/batch");
        var activeBatch = new MvcRequestMatcher(mappings, PATH + "/active-batch");
        var grant = new MvcRequestMatcher(mappings, PATH + "/{account}/invitation-grant");
        var verify = new MvcRequestMatcher(mappings, RELATIONS + "/verify");
        var invitation = new MvcRequestMatcher(mappings, RELATIONS + "/{membership}/invitation-grant");
        var state = new MvcRequestMatcher(mappings, AuthStateLookup.PATH);
        var token = new MvcRequestMatcher(mappings, WechatServiceAccess.TOKEN);
        var recipient = new MvcRequestMatcher(mappings, WechatServiceAccess.RECIPIENT);
        return http.securityMatcher(new OrRequestMatcher(search, batch, activeBatch, grant, verify, invitation, state,
                        token, recipient))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override
                    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                                    FilterChain chain) throws IOException, ServletException {
                        request.setAttribute(ApiError.class.getName(), MediaType.APPLICATION_JSON);
                        long start = System.nanoTime();
                        boolean recovery = state.matches(request);
                        Operation operation = null;
                        MvcRequestMatcher route;
                        String action;
                        if (recovery) {
                            route = state;
                            action = "AUTH_STATE";
                        } else if (token.matches(request)) {
                            route = token;
                            operation = Operation.WECHAT_TOKEN;
                            action = operation.name();
                        } else if (recipient.matches(request)) {
                            route = recipient;
                            operation = Operation.WECHAT_RECIPIENT;
                            action = operation.name();
                        } else if (verify.matches(request)) {
                            route = verify;
                            action = MemberReadAccess.VERIFY;
                        } else if (invitation.matches(request)) {
                            route = invitation;
                            action = "MEMBERSHIP_INVITATION_GRANT";
                        } else if (activeBatch.matches(request)) {
                            route = activeBatch;
                            action = "MEMBER_ACTIVE_BATCH";
                        } else if (batch.matches(request)) {
                            route = batch;
                            action = "MEMBER_BATCH";
                        } else if (grant.matches(request)) {
                            route = grant;
                            action = "INVITATION_GRANT";
                        } else {
                            route = search;
                            action = "MEMBER_SEARCH";
                        }
                        UUID tenant = recovery || route == token ? null
                                : InternalJson.parseId(route.matcher(request).getVariables().get("tenant"));
                        Object scope;
                        MemberServiceIdentity.Caller caller = null;
                        ErrorCode error = null;
                        boolean completed = false;
                        try {
                            try {
                                caller = identities.authenticate(request);
                                caller.checkSource(request);
                                if (recovery) {
                                    lookup.limit(caller.serviceId());
                                    scope = caller.productCode();
                                } else if (operation != null) {
                                    scope = wechat.admit(caller, tenant, operation);
                                    if ((route == recipient && tenant == null) || request.getQueryString() != null
                                            || request.getHeader("Authorization") != null || !"POST".equals(request.getMethod())) {
                                        throw new BusinessException(ErrorCode.INVALID_REQUEST);
                                    }
                                } else {
                                    access.limit(caller.serviceId(), action);
                                    scope = new MemberReadAccess.Scope(tenant, caller.productCode());
                                    if (tenant == null) {
                                        throw new BusinessException(ErrorCode.INVALID_REQUEST);
                                    }
                                }
                            } catch (BusinessException ex) {
                                error = ex.code();
                                response.setStatus(error.status().value());
                                errors.resolveException(request, response, null, ex);
                                return;
                            }
                            SecurityContextHolder.getContext().setAuthentication(
                                    UsernamePasswordAuthenticationToken.authenticated(scope, null, List.of()));
                            chain.doFilter(request, response);
                            completed = true;
                        } finally {
                            if (request.getAttribute(DispatcherServlet.EXCEPTION_ATTRIBUTE) instanceof BusinessException ex) {
                                error = ex.code();
                            }
                            if (operation != null) {
                                String result = completed && response.getStatus() < 300 ? "SUCCESS"
                                        : error == null ? "FAILURE" : error.name();
                                wechat.record(operation, result, start);
                            }
                            try {
                                if (recovery) {
                                    tenant = (UUID) request.getAttribute(AuthStateLookup.PATH);
                                }
                                audit.recordService(request, caller == null ? null : caller.serviceId(), tenant, action,
                                        caller == null ? null : caller.productCode(), completed && response.getStatus() < 300, error);
                            } catch (DataAccessException | TransactionException ex) {
                                logger.error("Internal service audit unavailable");
                            }
                        }
                    }
                }, AnonymousAuthenticationFilter.class).build();
    }
}
