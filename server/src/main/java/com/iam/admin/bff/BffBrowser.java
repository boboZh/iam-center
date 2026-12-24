package com.iam.admin.bff;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;

import com.iam.common.BrowserOrigin;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
final class BffBrowser {
    static final String COOKIE = "__Host-iam-admin";
    static final String CSRF = "X-CSRF-Token";
    private static final SecureRandom RANDOM = new SecureRandom();
    final String issuer;
    final String redirect;
    final String origin;

    BffBrowser(@Value("${iam.issuer:}") String issuer, @Value("${IAM_ADMIN_BFF_REDIRECT_URI:}") String redirect) {
        this.issuer = issuer;
        this.redirect = redirect;
        this.origin = BrowserOrigin.from(redirect);
    }

    void requireConfiguration() {
        URI callback = URI.create(redirect);
        URI portal = URI.create(issuer);
        if (origin == null || BrowserOrigin.from(issuer) == null || origin.equals(BrowserOrigin.from(issuer))
                || callback.getHost().equalsIgnoreCase(portal.getHost())
                || callback.getRawUserInfo() != null || callback.getRawFragment() != null
                || !"/bff/admin/callback".equals(callback.getRawPath())
                || portal.getRawUserInfo() != null || portal.getRawQuery() != null || portal.getRawFragment() != null) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    static String random() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String setCookie(String value) {
        var builder = ResponseCookie.from(COOKIE, value).secure(true).httpOnly(true).sameSite("Lax").path("/");
        if (value.isEmpty()) builder.maxAge(0);
        return builder.build().toString();
    }

    static String csrf(String cookie) {
        return SessionDigest.hash("iam:bff:admin:csrf:" + cookie);
    }

    static String key(String cookie) {
        return "iam:bff:admin:" + SessionDigest.hash(cookie);
    }

    static String cookie(HttpServletRequest request) {
        String value = null;
        if (request.getCookies() != null) {
            for (var cookie : request.getCookies()) {
                if (!COOKIE.equals(cookie.getName())) continue;
                if (value != null || !cookie.getValue().matches("[A-Za-z0-9_-]{43}")) throw denied();
                value = cookie.getValue();
            }
        }
        return value;
    }

    String requireWrite(HttpServletRequest request) {
        String cookie = cookie(request);
        var origins = Collections.list(request.getHeaders("Origin"));
        var tokens = Collections.list(request.getHeaders(CSRF));
        if (cookie == null || origin == null || origins.size() != 1 || !origin.equals(origins.getFirst())
                || tokens.size() != 1 || !MessageDigest.isEqual(csrf(cookie).getBytes(StandardCharsets.UTF_8),
                        tokens.getFirst().getBytes(StandardCharsets.UTF_8))) throw denied();
        return cookie;
    }

    static BusinessException denied() {
        return new BusinessException(ErrorCode.ACCESS_DENIED);
    }
}
