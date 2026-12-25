package com.iam.admin.bff;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.client.ClientIds;
import com.iam.token.AccessTokenVerifier;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.servlet.util.matcher.MvcRequestMatcher;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.handler.HandlerMappingIntrospector;

/** 只补记 BFF 本地拒绝。回环请求由上游自己的安全链审计。 */
final class BffFailureAudit extends OncePerRequestFilter {
    private static final String FORWARDED = BffFailureAudit.class.getName() + ".forwarded";
    private static final String IDENTITY = BffFailureAudit.class.getName() + ".identity";
    private record Identity(UUID actor, UUID tenant) {}
    private record Route(MvcRequestMatcher matcher, String action) {}
    private final SecurityAudit audit;
    private final List<Route> routes;

    BffFailureAudit(SecurityAudit audit, HandlerMappingIntrospector mappings) {
        this.audit = audit;
        var mvc = new MvcRequestMatcher.Builder(mappings);
        routes = List.of(
                new Route(mvc.pattern("/bff/admin/session"), "BFF_SESSION"),
                new Route(mvc.pattern("/bff/admin/login"), "BFF_LOGIN"),
                new Route(mvc.pattern("/bff/admin/callback"), "BFF_CALLBACK"),
                new Route(mvc.pattern("/bff/admin/logout"), "BFF_LOGOUT"),
                new Route(mvc.pattern("/bff/admin/logout-all"), "BFF_LOGOUT_ALL"),
                new Route(mvc.pattern("/bff/admin/invitation-products"), "BFF_PROXY_READ"),
                new Route(mvc.pattern(HttpMethod.GET, "/bff/admin/api/admin/**"), "BFF_PROXY_READ"),
                new Route(mvc.pattern(HttpMethod.HEAD, "/bff/admin/api/admin/**"), "BFF_PROXY_READ"),
                new Route(mvc.pattern("/bff/admin/api/admin/**"), "BFF_PROXY_WRITE"));
    }

    static void authenticated(AccessTokenVerifier.Claims claims) {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
            attributes.getRequest().setAttribute(IDENTITY, new Identity(claims.actor(), claims.tenant()));
        }
    }

    static ResponseEntity<byte[]> forwarded(HttpServletRequest request, ResponseEntity<byte[]> reply) {
        if (reply.getStatusCode().isError()) request.setAttribute(FORWARDED, true);
        return reply;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean completed = false;
        try {
            chain.doFilter(request, response);
            completed = true;
        } finally {
            // 退出清理或响应写出本身失败时，仍须记录本地异常。
            boolean forwarded = Boolean.TRUE.equals(request.getAttribute(FORWARDED))
                    && request.getAttribute(DispatcherServlet.EXCEPTION_ATTRIBUTE) == null;
            if ((!completed || response.getStatus() >= 400 && !forwarded) && !audit.recorded(request)) {
                try {
                    String action = routes.stream().filter(route -> route.matcher().matches(request))
                            .map(Route::action).findFirst().orElse("BFF_REQUEST");
                    var identity = (Identity) request.getAttribute(IDENTITY);
                    audit.record(request, identity == null ? null : identity.actor(),
                            identity == null ? null : identity.tenant(), action, ClientIds.ADMIN_WEB, false, null);
                } catch (RuntimeException unavailable) {
                    logger.error("BFF rejection audit unavailable");
                }
            }
        }
    }
}
