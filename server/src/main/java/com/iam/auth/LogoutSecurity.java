package com.iam.auth;

import org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@AutoConfiguration(after = {SecurityAutoConfiguration.class, ManagementWebSecurityAutoConfiguration.class})
public class LogoutSecurity {
    @Bean
    @Order(4)
    SecurityFilterChain logoutChain(HttpSecurity http) throws Exception {
        // 只放行到专用控制器，由其分别验证 Bearer 或 Portal Cookie + Origin + 会话 CSRF。
        return http.securityMatcher(LogoutController.PATH, LogoutController.ALL)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth.requestMatchers(HttpMethod.POST, LogoutController.PATH, LogoutController.ALL)
                        .permitAll().anyRequest().denyAll())
                .build();
    }
}
