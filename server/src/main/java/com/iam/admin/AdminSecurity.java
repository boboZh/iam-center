package com.iam.admin;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

import com.iam.admin.AdminAccess.Scope;
import com.iam.audit.SecurityAudit;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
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
import org.springframework.transaction.TransactionException;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

// 在 Boot 默认链注册后追加专用链，保留 OIDC、Actuator 和其他路径的默认保护。
@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class AdminSecurity {
    @Bean
    @Order(1)
    SecurityFilterChain adminChain(HttpSecurity http, AdminAccess access, SecurityAudit audit,
            SensitiveOperations sensitive,
            @Qualifier("mvcHandlerMappingIntrospector") HandlerMappingIntrospector mappings,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        var outboxRoute = new MvcRequestMatcher(mappings, "/api/admin/auth-state/outbox/**");
        var guardRoute = new MvcRequestMatcher(mappings, "/api/admin/auth-state/guards/**");
        var members = new MvcRequestMatcher(mappings, "/api/admin/tenants/{tenant}/members");
        var memberships = new MvcRequestMatcher(mappings, "/api/admin/tenants/{tenant}/memberships/**");
        var subscribed = new MvcRequestMatcher(mappings, "/api/admin/tenants/{tenant}/subscribed-products/**");
        var invitations = new MvcRequestMatcher(mappings, "/api/admin/tenants/{tenant}/invitations/**");
        var logs = new MvcRequestMatcher(mappings, "/api/admin/audit-logs");
        var auditRoute = new AdminAuditRoute(mappings);
        return http.securityMatcher("/api/admin/**")
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override
                    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                                    FilterChain chain) throws IOException, ServletException {
                        // 鉴权失败也要按 MVC 应用内路径审计，避免上下文前缀和路径编码干扰。
                        // 入口拒绝和事务内撤权共用同一种错误响应，避免混合 Accept 导致错误码丢失。
                        request.setAttribute(ApiError.class.getName(), MediaType.APPLICATION_JSON);
                        boolean outbox = outboxRoute.matches(request);
                        AdminAccess.Identity session = null;
                        try {
                            try {
                                session = access.verifyToken(request.getHeader("Authorization"));
                                var memberRoute = members.matcher(request);
                                if (!memberRoute.isMatch()) memberRoute = memberships.matcher(request);
                                if (!memberRoute.isMatch()) memberRoute = invitations.matcher(request);
                                if (!memberRoute.isMatch()) memberRoute = subscribed.matcher(request);
                                Scope scope = Scope.PLATFORM;
                                if (memberRoute.isMatch()) {
                                    scope = Scope.MEMBERS;
                                } else if (logs.matches(request) && "GET".equals(request.getMethod())) {
                                    scope = Scope.AUDIT;
                                }
                                access.authorize(session, scope, memberRoute.getVariables().get("tenant"));
                            } catch (BusinessException ex) {
                                reject(errors, request, response, ex);
                                return;
                            } catch (DataAccessException | TransactionException ex) {
                                reject(errors, request, response, new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE));
                                return;
                            }
                            // 已授权且路径已确定操作，参数绑定或响应协商失败也计入请求额度。
                            try {
                                auditRoute.checkLimits(sensitive, request, session);
                            } catch (BusinessException ex) {
                                // 此时尚未进入 DispatcherServlet，显式保留失败审计需要的错误码。
                                request.setAttribute(DispatcherServlet.EXCEPTION_ATTRIBUTE, ex);
                                reject(errors, request, response, ex);
                                return;
                            }
                            SecurityContextHolder.getContext().setAuthentication(
                                    UsernamePasswordAuthenticationToken.authenticated(session, null, List.of()));
                            chain.doFilter(request, response);
                        } finally {
                            var identity = session;
                            try {
                                if (outbox || guardRoute.matches(request)) {
                                    writeAudit(audit, request, response, identity, outbox);
                                } else if (response.getStatus() >= 400 && !audit.recorded(request)) {
                                    auditRoute.recordFailure(audit, request, identity);
                                }
                            } catch (DataAccessException | TransactionException ex) {
                                logger.error("Admin audit unavailable");
                            }
                        }
                    }
                }, AnonymousAuthenticationFilter.class).build();
    }

    private static void reject(HandlerExceptionResolver errors, HttpServletRequest request,
                               HttpServletResponse response, BusinessException rejection) {
        response.setStatus(rejection.code().status().value());
        errors.resolveException(request, response, null, rejection);
    }

    private static void writeAudit(SecurityAudit audit, HttpServletRequest request, HttpServletResponse response,
                                   AdminAccess.Identity identity, boolean outbox) {
        var recovery = (GuardController.Recovery) request.getAttribute(GuardController.RECOVERY);
        UUID actor = identity == null ? null : identity.actor();
        UUID tenant = identity == null ? null : identity.tenant();
        boolean post = "POST".equals(request.getMethod());
        String action = outbox ? (post ? "OUTBOX_RETRY" : "OUTBOX_LIST") : (post ? "GUARD_RECOVER" : "GUARD_LIST");
        String target = outbox ? "iam_auth_state_outbox" : "iam_auth_state_guard";
        if (request.getAttribute(GuardController.RETRY) instanceof String name) {
            target = name;
            tenant = GuardController.tenantId(name);
        }
        if (recovery != null) {
            tenant = GuardController.tenantId(recovery.key().value());
            target = recovery.key().value();
        }
        audit.record(request, actor, tenant, action, target, response.getStatus() < 300,
                recovery == null ? null : recovery.operation());
    }
}
