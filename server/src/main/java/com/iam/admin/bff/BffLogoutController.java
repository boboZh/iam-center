package com.iam.admin.bff;

import java.io.IOException;
import java.net.http.HttpRequest;
import java.util.Map;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
final class BffLogoutController {
    private final BffBrowser browser;
    private final BffAuthorized authorized;
    private final BffTransport transport;

    BffLogoutController(BffBrowser browser, BffAuthorized authorized, BffTransport transport) {
        this.browser = browser;
        this.authorized = authorized;
        this.transport = transport;
    }

    @PostMapping("/bff/admin/logout")
    ResponseEntity<?> logout(HttpServletRequest request, HttpServletResponse response) throws IOException {
        return end(request, response, false);
    }

    @PostMapping("/bff/admin/logout-all")
    ResponseEntity<?> logoutAll(HttpServletRequest request, HttpServletResponse response) throws IOException {
        return end(request, response, true);
    }

    private ResponseEntity<?> end(HttpServletRequest request, HttpServletResponse response, boolean all) throws IOException {
        browser.requireConfiguration();
        String cookie = browser.requireWrite(request);
        if (request.getHeader(HttpHeaders.AUTHORIZATION) != null || request.getQueryString() != null
                || request.getInputStream().read() != -1) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        try {
            String path = all ? "/api/auth/logout-all" : "/api/auth/logout";
            var upstream = authorized.send(cookie, response, access -> transport.send(path, HttpRequest.newBuilder()
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + access).header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                    .POST(HttpRequest.BodyPublishers.noBody())));
            if (upstream.statusCode() != 204) {
                if (upstream.statusCode() < 400 || upstream.statusCode() >= 500) throw BffTransport.unavailable();
                var reply = ResponseEntity.status(upstream.statusCode()).cacheControl(CacheControl.noStore())
                        .contentType(MediaType.APPLICATION_JSON).body(upstream.body());
                return BffFailureAudit.forwarded(request, reply);
            }
            if (all) return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
            // 由管理站点发起顶层导航。Portal 只在同源确认后清理自己的 SSO。
            return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                    .body(Map.of("redirect", browser.issuer.replaceAll("/$", "") + "/logout"));
        } finally {
            // 上游结果未知时也结束本站会话，不宣告远端已撤销。
            authorized.clear(cookie, response);
        }
    }
}
