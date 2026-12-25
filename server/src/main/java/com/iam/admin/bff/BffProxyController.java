package com.iam.admin.bff;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.regex.Pattern;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
final class BffProxyController {
    private static final Pattern PATH = Pattern.compile("/api/admin/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*");
    private final BffAuthorized authorized;
    private final BffBrowser browser;
    private final BffTransport transport;
    private final ContentNegotiationManager negotiation;

    BffProxyController(BffAuthorized authorized, BffBrowser browser, BffTransport transport, ContentNegotiationManager negotiation) {
        this.authorized = authorized;
        this.browser = browser;
        this.transport = transport;
        this.negotiation = negotiation;
    }

    // 只允许会话所属企业的有效产品，浏览器不提供租户或上游路径。
    @GetMapping("/bff/admin/invitation-products")
    ResponseEntity<byte[]> invitationProducts(HttpServletRequest request, HttpServletResponse response)
            throws IOException, HttpMediaTypeNotAcceptableException {
        browser.requireConfiguration();
        if (request.getHeader(HttpHeaders.AUTHORIZATION) != null) throw BffBrowser.denied();
        if (request.getQueryString() != null || request.getInputStream().read() != -1) throw invalid();
        InternalJson.prepareResponse(negotiation, new ServletWebRequest(request), response);
        String cookie = BffBrowser.cookie(request);
        var view = authorized.view(cookie, response);
        if (!"tenant".equals(view.entry()) || !"TENANT_ADMIN".equals(view.role()) || view.tenant_id() == null) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        String path = "/api/iam/tenants/" + view.tenant_id() + "/products";
        var result = authorized.send(cookie, response, access -> transport.send(path, HttpRequest.newBuilder()
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + access).GET()));
        return BffFailureAudit.forwarded(request, reply(result));
    }

    @RequestMapping(value = "/bff/admin/api/admin/**", method = {RequestMethod.GET, RequestMethod.POST,
            RequestMethod.PATCH, RequestMethod.PUT, RequestMethod.DELETE})
    ResponseEntity<byte[]> proxy(HttpServletRequest request, HttpServletResponse response)
            throws IOException, HttpMediaTypeNotAcceptableException {
        browser.requireConfiguration();
        String method = request.getMethod();
        boolean read = "GET".equals(method);
        if ("HEAD".equals(method) || request.getHeader(HttpHeaders.AUTHORIZATION) != null) throw BffBrowser.denied();
        String cookie = read ? BffBrowser.cookie(request) : browser.requireWrite(request);
        String path = target(request);
        InternalJson.prepareResponse(negotiation, new ServletWebRequest(request), response);
        byte[] body = request.getInputStream().readAllBytes();
        if (body.length > 0 && (read || !json(request.getContentType()))) throw invalid();
        var result = authorized.send(cookie, response, access -> {
            // 管理平台自身的登记信息由部署运维维护。先识别操作者，拒绝交给 BFF 本地审计。
            if (!read && path.startsWith("/api/admin/clients/" + ClientIds.ADMIN_WEB + "/")) {
                throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            }
            var upstream = HttpRequest.newBuilder().header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + access);
            if (body.length > 0) upstream.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
            upstream.method(method, body.length == 0 ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(body));
            return transport.send(path, upstream);
        });
        return BffFailureAudit.forwarded(request, reply(result));
    }

    // 仅允许管理 API 的规范路径。保留查询参数的原编码和重复值，由上游执行字段校验。
    private String target(HttpServletRequest request) {
        String prefix = request.getContextPath() + "/bff/admin";
        String uri = request.getRequestURI();
        if (!uri.startsWith(prefix) || !PATH.matcher(uri.substring(prefix.length())).matches()) throw invalid();
        String query = request.getQueryString();
        String path = uri.substring(prefix.length()) + (query == null ? "" : "?" + query);
        try {
            if (URI.create(path).getRawFragment() != null) throw invalid();
            return path;
        } catch (IllegalArgumentException malformed) {
            throw invalid();
        }
    }

    private ResponseEntity<byte[]> reply(HttpResponse<byte[]> upstream) {
        int status = upstream.statusCode();
        if (status >= 300 && status < 400) throw BffTransport.unavailable();
        var result = ResponseEntity.status(status).cacheControl(CacheControl.noStore());
        upstream.headers().firstValue(HttpHeaders.RETRY_AFTER).ifPresent(value -> result.header(HttpHeaders.RETRY_AFTER, value));
        if (status == 204) return result.build();
        if (!json(upstream.headers().firstValue(HttpHeaders.CONTENT_TYPE).orElse(null))) throw BffTransport.unavailable();
        return result.contentType(MediaType.APPLICATION_JSON).body(upstream.body());
    }

    private boolean json(String value) {
        if (value == null) return false;
        try {
            var type = MediaType.parseMediaType(value);
            return MediaType.APPLICATION_JSON.includes(type) && InternalJson.supportsUtf8(type);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private static BusinessException invalid() { return new BusinessException(ErrorCode.INVALID_REQUEST); }
}
