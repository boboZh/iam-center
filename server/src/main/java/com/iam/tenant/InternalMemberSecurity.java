package com.iam.tenant;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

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
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.transaction.TransactionException;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.HandlerExceptionResolver;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class InternalMemberSecurity {
    static final String PATH = "/internal/iam/tenants/{tenant}/members";

    @Bean
    @Order(2)
    SecurityFilterChain internalMembers(HttpSecurity http, MemberServiceIdentity identities, MemberReadAccess access,
            SecurityAudit audit, @Qualifier("mvcHandlerMappingIntrospector") HandlerMappingIntrospector mappings,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver errors) throws Exception {
        var search = new MvcRequestMatcher(mappings, PATH);
        var batch = new MvcRequestMatcher(mappings, PATH + "/batch");
        return http.securityMatcher(new OrRequestMatcher(search, batch))
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .addFilterBefore(new OncePerRequestFilter() {
                    @Override
                    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                                    FilterChain chain) throws IOException, ServletException {
                        request.setAttribute(ApiError.class.getName(), MediaType.APPLICATION_JSON);
                        var match = batch.matcher(request);
                        String action = match.isMatch() ? "MEMBER_BATCH" : "MEMBER_SEARCH";
                        String pathId = (match.isMatch() ? match : search.matcher(request)).getVariables().get("tenant");
                        UUID tenant = parseId(pathId);
                        MemberServiceIdentity.Caller caller = null;
                        ErrorCode error = null;
                        boolean completed = false;
                        try {
                            try {
                                caller = identities.authenticate(request);
                                caller.checkSource(request);
                                access.limit(caller.serviceId(), action);
                                if (tenant == null) {
                                    throw new BusinessException(ErrorCode.INVALID_REQUEST);
                                }
                            } catch (BusinessException ex) {
                                error = ex.code();
                                response.setStatus(error.status().value());
                                errors.resolveException(request, response, null, ex);
                                return;
                            }
                            var scope = new MemberReadAccess.Scope(tenant, caller.productCode());
                            SecurityContextHolder.getContext().setAuthentication(
                                    UsernamePasswordAuthenticationToken.authenticated(scope, null, List.of()));
                            chain.doFilter(request, response);
                            completed = true;
                        } finally {
                            if (request.getAttribute(DispatcherServlet.EXCEPTION_ATTRIBUTE) instanceof BusinessException ex) {
                                error = ex.code();
                            }
                            try {
                                audit.recordService(request, caller == null ? null : caller.serviceId(), tenant, action,
                                        caller == null ? null : caller.productCode(), completed && response.getStatus() < 300, error);
                            } catch (DataAccessException | TransactionException ex) {
                                logger.error("Internal member audit unavailable");
                            }
                        }
                    }
                }, AnonymousAuthenticationFilter.class).build();
    }

    static UUID parseId(String raw) {
        if (raw == null || raw.length() != 36) {
            return null;
        }
        try {
            UUID id = UUID.fromString(raw);
            return id.toString().equals(raw) ? id : null;
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }
}
