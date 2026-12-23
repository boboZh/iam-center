package com.iam.auth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.Collections;
import java.util.Locale;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.tomcat.util.net.IPv6Utils;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
final class PortalSession {
    static final String COOKIE = "__Host-iam";
    static final String CLEAR = ResponseCookie.from(COOKIE, "").secure(true).httpOnly(true)
            .sameSite("Lax").path("/").maxAge(0).build().toString();

    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final String origin;
    private final AccountAccessService accounts;

    PortalSession(JdbcTemplate jdbc, Clock clock, AccountAccessService accounts, @Value("${iam.issuer:}") String issuer) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.accounts = accounts;
        origin = portalOrigin(issuer);
    }

    private static String portalOrigin(String issuer) {
        if (issuer.isBlank()) {
            return null;
        }
        URI uri = URI.create(issuer);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null) {
            return null;
        }
        // 浏览器序列化 Origin 时主机名小写，省略 HTTPS 默认端口和路径。
        int port = uri.getPort();
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.startsWith("[")) {
            // 浏览器不接受带接口区域标识的 IPv6 URL，不能去掉区域后扩大可信来源。
            if (host.contains("%")) {
                return null;
            }
            host = ipv6Host(host.substring(1, host.length() - 1));
        }
        return "https://" + host + (port == -1 || port == 443 ? "" : ":" + port);
    }

    private static String ipv6Host(String literal) {
        // URI 已校验字面量。浏览器把末尾的点分十进制也序列化为两个十六进制组。
        if (literal.contains(".")) {
            int tail = literal.lastIndexOf(':') + 1;
            String[] bytes = literal.substring(tail).split("\\.");
            int high = Integer.parseInt(bytes[0]) * 256 + Integer.parseInt(bytes[1]);
            int low = Integer.parseInt(bytes[2]) * 256 + Integer.parseInt(bytes[3]);
            literal = literal.substring(0, tail) + Integer.toHexString(high) + ":" + Integer.toHexString(low);
        }
        return "[" + IPv6Utils.canonize(literal) + "]";
    }

    record Identity(UUID account, long version, String hash) {
        @Override public String toString() { return "PortalSession[REDACTED]"; }
    }

    boolean hasCookie(HttpServletRequest request) {
        return request.getCookies() != null && java.util.Arrays.stream(request.getCookies())
                .anyMatch(cookie -> COOKIE.equals(cookie.getName()));
    }

    Identity authenticate(HttpServletRequest request) {
        String value = null;
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if (COOKIE.equals(cookie.getName())) {
                    if (value != null) {
                        throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
                    }
                    value = cookie.getValue();
                }
            }
        }
        if (value == null || value.isBlank()) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        var origins = Collections.list(request.getHeaders(HttpHeaders.ORIGIN));
        var tokens = Collections.list(request.getHeaders("X-CSRF-Token"));
        if (origin == null || origins.size() != 1 || !origin.equals(origins.getFirst()) || tokens.size() != 1
                || !MessageDigest.isEqual(csrf(value).getBytes(StandardCharsets.UTF_8),
                        tokens.getFirst().getBytes(StandardCharsets.UTF_8))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        String hash = SessionDigest.hash(value);
        Timestamp now = Timestamp.from(clock.instant());
        var sessions = jdbc.query("""
                SELECT s.account_id,s.account_token_version FROM iam_sso_session s JOIN iam_account a USING(account_id)
                WHERE session_hash=? AND revoked_at IS NULL AND idle_expires_at>? AND absolute_expires_at>?
                  AND s.account_token_version=a.account_token_version AND a.status='ACTIVE'
                """, (row, i) -> new Identity(row.getObject(1, UUID.class), row.getLong(2), hash), hash, now, now);
        if (sessions.size() != 1) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
        return sessions.getFirst();
    }

    void logoutAll(Identity session) {
        accounts.logoutAll(session.account(), session.version(), () -> {
            Timestamp now = Timestamp.from(clock.instant());
            var owners = jdbc.queryForList("""
                    SELECT account_id FROM iam_sso_session
                    WHERE session_hash=? AND account_id=? AND account_token_version=? AND revoked_at IS NULL
                      AND idle_expires_at>? AND absolute_expires_at>? FOR UPDATE
                    """, UUID.class, session.hash(), session.account(), session.version(), now, now);
            if (owners.isEmpty()) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
        });
    }

    void logout(Identity session) {
        Timestamp now = Timestamp.from(clock.instant());
        int count = jdbc.update("""
                UPDATE iam_sso_session SET revoked_at=? WHERE session_hash=? AND account_id=?
                  AND account_token_version=? AND revoked_at IS NULL AND idle_expires_at>? AND absolute_expires_at>?
                """, now, session.hash(), session.account(), session.version(), now, now);
        if (count != 1) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
    }

    // Portal 渲染时由服务端注入。用途前缀隔离 CSRF 值与数据库会话摘要。
    static String csrf(String cookie) {
        return SessionDigest.hash("iam:portal:csrf:" + cookie);
    }
}
