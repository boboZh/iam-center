package com.iam.admin.bff;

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
public class AdminBffSecurity {
    @Bean @Order(8)
    SecurityFilterChain workspace(HttpSecurity http) throws Exception {
        // 各入口在业务快照内通过 WorkspaceAccess 校验工作区身份和操作范围。
        return http.securityMatcher("/api/v2/workspace", "/api/v2/workspace/choices", "/api/v2/tenants/**")
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.disable())
                .csrf(c -> c.disable())
                .authorizeHttpRequests(a -> a.anyRequest().permitAll())
                .build();
    }

    @Bean @Order(8)
    SecurityFilterChain adminBff(HttpSecurity http, SecurityAudit audit, HandlerMappingIntrospector mappings) throws Exception {
        // BFF 使用自己的 Cookie 和会话绑定 CSRF，不创建 JSESSIONID。
        return http.securityMatcher("/bff/admin/**")
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.disable())
                .addFilterBefore(new BffFailureAudit(audit, mappings), SecurityContextHolderFilter.class)
                .csrf(c -> c.disable())
                .authorizeHttpRequests(a -> a
                        .requestMatchers(HttpMethod.GET, "/bff/admin/session", "/bff/admin/callback",
                                "/bff/admin/invitation-products").permitAll()
                        .requestMatchers(HttpMethod.POST, "/bff/admin/login", "/bff/admin/logout", "/bff/admin/logout-all").permitAll()
                        .requestMatchers("/bff/admin/api/admin/**").permitAll()
                        .anyRequest().denyAll())
                .build();
    }
}
