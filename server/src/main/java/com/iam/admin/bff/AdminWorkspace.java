package com.iam.admin.bff;

import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import com.iam.auth.WorkspaceSessions;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Component
public class AdminWorkspace implements WebMvcConfigurer, HandlerInterceptor {
    private final BffAuthorized authorized;
    private final BffBrowser browser;
    private final BffSessions sessions;
    private final WorkspaceSessions workspaces;
    private final JdbcTemplate jdbc;

    public AdminWorkspace(BffAuthorized authorized, BffBrowser browser, BffSessions sessions,
                          WorkspaceSessions workspaces, JdbcTemplate jdbc) {
        this.authorized = authorized;
        this.browser = browser;
        this.sessions = sessions;
        this.workspaces = workspaces;
        this.jdbc = jdbc;
    }

    private static String binding(String cookie) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(HexFormat.of()
                .parseHex(SessionDigest.hash("iam:workspace:admin:"+cookie)));
    }

    static String cookie(String raw) {
        return ResponseCookie.from(WorkspaceSessions.COOKIE,binding(raw))
                .secure(true).httpOnly(true).sameSite("Lax").path("/").build().toString();
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(this).addPathPatterns("/api/v2/workspace","/api/v2/workspace/choices","/api/v2/tenants/**");
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        response.setHeader("Cache-Control","no-store");
        String site = request.getHeader("Sec-Fetch-Site");
        if (request.getHeader("Authorization")!=null || site!=null && !"same-origin".equals(site))
            throw BffBrowser.denied();
        String cookie = BffBrowser.cookie(request);
        if (cookie!=null) {
            browser.requireConfiguration();
            if (!"GET".equals(request.getMethod())) browser.requireWrite(request);
            if (!binding(cookie).equals(WorkspaceSessions.value(request,WorkspaceSessions.COOKIE))) throw BffBrowser.denied();
            // 提前完成可能需要的令牌刷新，锁内只复核当前会话。
            var view = authorized.view(cookie,response);
            if (!"TENANT_ADMIN".equals(view.role())) throw BffBrowser.denied();
        }
        return true;
    }

    public String csrf(HttpServletRequest request) {
        String cookie = BffBrowser.cookie(request);
        return cookie==null ? workspaces.csrf(request) : BffBrowser.csrf(cookie);
    }

    public WorkspaceSessions.State read(HttpServletRequest request) {
        String cookie = BffBrowser.cookie(request);
        if (cookie==null) return workspaces.read(request,!"GET".equals(request.getMethod()));
        String raw = WorkspaceSessions.value(request,WorkspaceSessions.COOKIE);
        if (!binding(cookie).equals(raw)) throw BffBrowser.denied();
        var session = sessions.read(cookie).session();
        var view = sessions.view(session);
        if (!"TENANT_ADMIN".equals(view.role())) throw BffBrowser.denied();
        var claims = session.claims();
        return jdbc.query("""
                SELECT s.membership_id,s.absolute_expires_at
                FROM iam_refresh_session s JOIN iam_account_tenant m ON m.tenant_id=s.tenant_id AND m.id=s.membership_id
                JOIN iam_account a ON a.account_id=m.account_id
                WHERE s.session_id=? AND s.tenant_id=? AND m.account_id=? AND s.audience='IAM_ADMIN'
                  AND a.account_type='TENANT_ADMIN' AND m.iam_role='TENANT_ADMIN'
                """, rs -> {
            if (!rs.next()) throw new BusinessException(ErrorCode.SESSION_REVOKED);
            return workspaces.admin(raw,claims.sid(),claims.actor(),claims.tenant(),rs.getObject(1,UUID.class),
                    rs.getTimestamp(2).toInstant());
        },claims.sid(),claims.tenant(),claims.actor());
    }
}
