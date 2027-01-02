package com.iam.auth;

import java.util.Map;

import com.iam.audit.SecurityAudit;

import org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class WebLoginSecurity {
    @Bean @Order(5)
    SecurityFilterChain webLogin(HttpSecurity http, SecurityAudit audit, HandlerMappingIntrospector mappings) throws Exception {
        // Portal 写操作核对 Origin 和会话绑定 CSRF，切换租户只接受 Bearer AT。
        var actions = Map.ofEntries(
                Map.entry("/api/invitations/accept", "INVITATION_ACCEPT"),
                Map.entry("/api/invitations/preview", "INVITATION_PREVIEW"),
                Map.entry("/api/auth/workspace/start", "WORKSPACE_START"),
                Map.entry("/api/auth/workspace/login", "LOGIN"),
                Map.entry("/api/auth/workspace/sms", "SMS_SEND"),
                Map.entry("/api/auth/login", "LOGIN"),
                Map.entry("/api/auth/confirm-tenant", "CONFIRM_TENANT"),
                Map.entry("/api/auth/change-password", "CHANGE_PASSWORD"),
                Map.entry("/api/auth/switch-tenant", "SWITCH_TENANT"),
                Map.entry("/api/auth/wechat/login", "WECHAT_LOGIN"),
                Map.entry("/api/auth/wechat/bind", "WECHAT_BIND"),
                Map.entry("/api/auth/refresh", "REFRESH"),
                Map.entry("/api/auth/sms/send", "SMS_SEND"),
                Map.entry("/api/auth/login/sms", "LOGIN"),
                Map.entry("/api/auth/password/set", "SET_PASSWORD"),
                Map.entry("/api/auth/password/reset-by-sms", "RESET_PASSWORD"));
        String[] paths = actions.keySet().toArray(String[]::new);
        return http.securityMatcher(paths)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(new AuthFailureAudit(audit, mappings, actions), SecurityContextHolderFilter.class)
                .csrf(c -> c.disable())
                .authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.POST, paths).permitAll().anyRequest().denyAll())
                .build();
    }

    @Bean @Order(7)
    SecurityFilterChain currentIdentity(HttpSecurity http) throws Exception {
        String[] paths = {PortalContextController.PATH, "/api/iam/me", "/api/iam/tenants/{tenant_id}/products",
                "/api/iam/tenants/{tenant_id}/membership"};
        return http.securityMatcher(paths)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a.requestMatchers(HttpMethod.GET, paths).permitAll().anyRequest().denyAll())
                .build();
    }
}
