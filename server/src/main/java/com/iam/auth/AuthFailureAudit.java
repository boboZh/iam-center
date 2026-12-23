package com.iam.auth;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

/** 补记控制器或认证提供者之前的拒绝，已完成领域审计的请求不重复写入。 */
final class AuthFailureAudit extends OncePerRequestFilter {
    private static final String ACTOR = AuthFailureAudit.class.getName() + ".actor";
    private final SecurityAudit audit;

    /** 微信已确认归属、尚未选定租户的拒绝也能定位账号。 */
    static void authenticated(UUID account) {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
            attributes.getRequest().setAttribute(ACTOR, account);
        }
    }

    private record Route(MvcRequestMatcher matcher, String action) {}
    private final List<Route> routes;

    AuthFailureAudit(SecurityAudit audit, HandlerMappingIntrospector mappings, Map<String, String> actions) {
        this.audit = audit;
        var mvc = new MvcRequestMatcher.Builder(mappings);
        this.routes = actions.entrySet().stream()
                .map(entry -> new Route(mvc.pattern(entry.getKey()), entry.getValue())).toList();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean completed = false;
        try {
            chain.doFilter(request, response);
            completed = true;
        } finally {
            // 与安全链和 MVC 共用路径语义，普通字母编码及 context-path 不能绕过审计。
            String action = routes.stream().filter(route -> route.matcher().matches(request))
                    .map(Route::action).findFirst().orElse(null);
            if (action != null && (!completed || response.getStatus() >= 400) && !audit.recorded(request)) {
                try {
                    // 身份尚未确认的拒绝只记录固定目标，不能使用请求参数或凭证作为目标。
                    var actor = (UUID) request.getAttribute(ACTOR);
                    audit.record(request, actor, null, action, "iam_account", false, null);
                } catch (RuntimeException unavailable) {
                    logger.error("Authentication rejection audit unavailable");
                }
            }
        }
    }
}
