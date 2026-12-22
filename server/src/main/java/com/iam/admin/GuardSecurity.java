package com.iam.admin;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.dao.DataAccessException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.transaction.TransactionException;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

// 在 Boot 默认链注册后追加专用链，保留 OIDC、Actuator 和其他路径的默认保护。
@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class GuardSecurity {
    @Bean
    @Order(1)
    SecurityFilterChain guardChain(HttpSecurity http, PlatformAccess access, SecurityAudit audit,
            @Qualifier("mvcHandlerMappingIntrospector") HandlerMappingIntrospector mappings,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        var outboxRoute = new MvcRequestMatcher(mappings, "/api/admin/auth-state/outbox/**");
        return http.securityMatcher("/api/admin/auth-state/guards", "/api/admin/auth-state/guards/**",
                        "/api/admin/auth-state/outbox", "/api/admin/auth-state/outbox/**")
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override
                    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                                    FilterChain chain) throws IOException, ServletException {
                        // 鉴权失败也要按 MVC 应用内路径审计，避免上下文前缀和路径编码干扰。
                        boolean outbox = outboxRoute.matches(request);
                        PlatformAccess.Identity session = null;
                        try {
                            session = access.verifyToken(request.getHeader("Authorization"));
                            access.requirePlatformAdmin(session);
                            SecurityContextHolder.getContext().setAuthentication(
                                    UsernamePasswordAuthenticationToken.authenticated(session.actor(), null, List.of()));
                            chain.doFilter(request, response);
                        } catch (BusinessException ex) {
                            errors.resolveException(request, response, null, ex);
                        } catch (DataAccessException | TransactionException ex) {
                            errors.resolveException(request, response, null,
                                    new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE));
                        } finally {
                            var identity = session;
                            try {
                                writeAudit(audit, request, response, identity, outbox);
                            } catch (DataAccessException | TransactionException ex) {
                                logger.error("Guard audit unavailable");
                            }
                        }
                    }
                }, AnonymousAuthenticationFilter.class).build();
    }

    private static void writeAudit(SecurityAudit audit, HttpServletRequest request, HttpServletResponse response,
                                   PlatformAccess.Identity identity, boolean outbox) {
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
