package com.iam.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import com.iam.common.BrowserOrigin;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateTransactions;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;

@Component
final class PortalSession {
    static final String COOKIE = "__Host-iam";
    static final String CLEAR = ResponseCookie.from(COOKIE, "").secure(true).httpOnly(true)
            .sameSite("Lax").path("/").maxAge(0).build().toString();

    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final String origin;
    private final AccountAccessService accounts;
    private final AuthStateTransactions transactions;
    private final SecureRandom random = new SecureRandom();
    private static final Duration IDLE_TTL = Duration.ofHours(8);
    private static final Duration ABSOLUTE_TTL = Duration.ofHours(24);

    PortalSession(JdbcTemplate jdbc, Clock clock, AccountAccessService accounts, AuthStateTransactions transactions,
                  @Value("${iam.issuer:}") String issuer) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.accounts = accounts;
        this.transactions = transactions;
        origin = BrowserOrigin.from(issuer);
    }

    /** 仅由服务端完成认证和门禁后调用；账号和版本不得取自浏览器请求体。 */
    Created create(UUID account, long version) {
        return create(account, version, Instant.MAX, PortalFlowStore.Source.PASSWORD);
    }

    Created create(UUID account, long version, Instant pendingExpiresAt, PortalFlowStore.Source source) {
        if (source != PortalFlowStore.Source.PASSWORD && source != PortalFlowStore.Source.SMS_CODE
                && source != PortalFlowStore.Source.INVITATION) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        if (origin == null) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String cookie = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        String hash = SessionDigest.hash(cookie);
        try {
            return transactions.executeWithResult(List.of(accountKey(account)), ordered -> {
                String type = requireAccount(account, version);
                if (source != PortalFlowStore.Source.PASSWORD && !"PERSONAL".equals(type)) {
                    throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
                }
                // 等待账号锁可能耗尽预会话剩余时间，按实际创建时刻复核固定截止时间。
                Instant now = clock.instant();
                if (!now.isBefore(pendingExpiresAt)) {
                    throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
                }
                jdbc.update("""
                        INSERT INTO iam_sso_session(session_hash,account_id,account_token_version,
                            created_at,last_seen_at,idle_expires_at,absolute_expires_at,authentication_method,authn_seq)
                        VALUES (?,?,?,?,?,?,?,?,nextval('iam_authn_order'))
                        """, hash, account, version, Timestamp.from(now), Timestamp.from(now),
                        Timestamp.from(now.plus(IDLE_TTL)), Timestamp.from(now.plus(ABSOLUTE_TTL)), source.name());
                return new Created(cookie, new Identity(account, version, hash));
            });
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    long sequence(Identity identity) {
        return jdbc.queryForObject("SELECT authn_seq FROM iam_sso_session WHERE session_hash=? AND account_id=?",
                Long.class, identity.hash(), identity.account());
    }

    void retire(Identity identity) {
        jdbc.update("""
                UPDATE iam_sso_session SET revoked_at=? WHERE session_hash=? AND account_id=? AND revoked_at IS NULL
                """, Timestamp.from(clock.instant()), identity.hash(), identity.account());
    }

    record Created(String cookie, Identity identity) {
        String setCookie() {
            return ResponseCookie.from(COOKIE, cookie).secure(true).httpOnly(true)
                    .sameSite("Lax").path("/").build().toString();
        }
        String csrfToken() { return csrf(cookie); }
        @Override public String toString() { return "PortalSession.Created[REDACTED]"; }
    }

    /** 授权页 GET 复用 SSO；写操作仍必须使用 authenticate 校验 Origin 和 CSRF。 */
    Identity reuse(HttpServletRequest request, TenantAuthorizationFlow.Entry entry) {
        String hash = SessionDigest.hash(cookie(request));
        try {
            var owners = jdbc.query("""
                    SELECT s.account_id,s.account_token_version FROM iam_sso_session s JOIN iam_account a USING(account_id)
                    WHERE session_hash=? AND a.account_type=?
                      AND (a.account_type='PERSONAL' OR s.authentication_method='PASSWORD')
                    """, (row, i) -> new Identity(row.getObject(1, UUID.class), row.getLong(2), hash), hash, entry.accountType);
            if (owners.size() != 1) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            Identity owner = owners.getFirst();
            return transactions.executeWithResult(List.of(accountKey(owner.account())), ordered -> {
                requireAccount(owner.account(), owner.version());
                // 与单会话退出串行，先锁行，再取时间，避免锁等待跨过到期点仍续期。
                var deadlines = jdbc.query("""
                        SELECT idle_expires_at,absolute_expires_at,last_seen_at,revoked_at
                        FROM iam_sso_session WHERE session_hash=? AND account_id=? AND account_token_version=?
                          AND (? OR authentication_method='PASSWORD') FOR UPDATE
                        """, (row, i) -> new Lifetime(row.getTimestamp(1).toInstant(), row.getTimestamp(2).toInstant(),
                        row.getTimestamp(3).toInstant(), row.getTimestamp(4) != null),
                        hash, owner.account(), owner.version(), entry == TenantAuthorizationFlow.Entry.BUSINESS);
                Instant now = clock.instant();
                if (deadlines.size() != 1 || !deadlines.getFirst().validAt(now)) {
                    throw new BusinessException(ErrorCode.SESSION_REVOKED);
                }
                Lifetime lifetime = deadlines.getFirst();
                // 实例间时钟轻微回退时，不倒退最后访问时间或缩短已有空闲期限。
                Instant seen = now.isBefore(lifetime.seen()) ? lifetime.seen() : now;
                Instant idle = seen.plus(IDLE_TTL);
                if (idle.isBefore(lifetime.idle())) idle = lifetime.idle();
                if (idle.isAfter(lifetime.absolute())) idle = lifetime.absolute();
                jdbc.update("UPDATE iam_sso_session SET last_seen_at=?,idle_expires_at=? WHERE session_hash=?",
                        Timestamp.from(seen), Timestamp.from(idle), hash);
                return owner;
            });
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private record Lifetime(Instant idle, Instant absolute, Instant seen, boolean revoked) {
        boolean validAt(Instant now) { return !revoked && now.isBefore(idle) && now.isBefore(absolute); }
    }

    private static String accountKey(UUID account) { return "iam:account:ver:" + account; }

    private String requireAccount(UUID account, long version) {
        var current = jdbc.query("""
                SELECT account_type FROM iam_account
                WHERE account_id=? AND status='ACTIVE' AND account_token_version=? FOR SHARE
                """, (row, i) -> row.getString(1), account, version);
        if (current.size() != 1) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
        if (Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=?)", Boolean.class, accountKey(account)))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        return current.getFirst();
    }

    record Identity(UUID account, long version, String hash) {
        @Override public String toString() { return "PortalSession[REDACTED]"; }
    }

    boolean hasCookie(HttpServletRequest request) {
        return request.getCookies() != null && java.util.Arrays.stream(request.getCookies())
                .anyMatch(cookie -> COOKIE.equals(cookie.getName()));
    }

    Identity authenticate(HttpServletRequest request) {
        String value = cookie(request);
        requireCsrf(request, value);
        return readIdentity(value);
    }

    Identity readIdentity(String value) {
        String hash = SessionDigest.hash(value);
        Timestamp now = Timestamp.from(clock.instant());
        var sessions = jdbc.query("""
                SELECT s.account_id,s.account_token_version FROM iam_sso_session s JOIN iam_account a USING(account_id)
                WHERE session_hash=? AND revoked_at IS NULL AND idle_expires_at>? AND absolute_expires_at>?
                  AND s.account_token_version=a.account_token_version AND a.status='ACTIVE'
                  AND (a.account_type='PERSONAL' OR s.authentication_method='PASSWORD')
                """, (row, i) -> new Identity(row.getObject(1, UUID.class), row.getLong(2), hash), hash, now, now);
        if (sessions.size() != 1) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
        return sessions.getFirst();
    }

    void requireOrigin(HttpServletRequest request) {
        var origins = Collections.list(request.getHeaders(HttpHeaders.ORIGIN));
        if (origin == null || origins.size() != 1 || !origin.equals(origins.getFirst())
                || request.getHeader("Authorization") != null || request.getQueryString() != null)
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
    }

    void requireCsrf(HttpServletRequest request, String value) {
        var origins = Collections.list(request.getHeaders(HttpHeaders.ORIGIN));
        var tokens = Collections.list(request.getHeaders("X-CSRF-Token"));
        if (origin == null || origins.size() != 1 || !origin.equals(origins.getFirst()) || tokens.size() != 1
                || !MessageDigest.isEqual(csrf(value).getBytes(StandardCharsets.UTF_8),
                        tokens.getFirst().getBytes(StandardCharsets.UTF_8))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
    }

    static String cookie(HttpServletRequest request) {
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
        return value;
    }

    void logoutAll(Identity session) {
        accounts.logoutAll(session.account(), session.version(), () -> requireCurrent(session));
    }

    // 密码登录产生的改密预会话尚无 SSO，但仍需复核账号版本和保护态。
    void requireLiveAccount(UUID account, long version) {
        transactions.execute(List.of(accountKey(account)), ordered -> requireAccount(account, version));
    }

    // 入口预检不延长会话。依赖此身份写入时仍须在写事务内复核。
    void requireLive(Identity session) {
        transactions.execute(List.of(accountKey(session.account())), ordered -> {
            requireAccount(session.account(), session.version());
            requireCurrent(session);
        });
    }

    void requireCurrent(Identity session) {
        var lifetimes = jdbc.query("""
                SELECT idle_expires_at,absolute_expires_at,last_seen_at FROM iam_sso_session
                WHERE session_hash=? AND account_id=? AND account_token_version=? AND revoked_at IS NULL
                  AND (authentication_method='PASSWORD' OR EXISTS (
                      SELECT FROM iam_account a WHERE a.account_id=iam_sso_session.account_id AND a.account_type='PERSONAL'))
                FOR UPDATE
                """, (row, i) -> new Lifetime(row.getTimestamp(1).toInstant(), row.getTimestamp(2).toInstant(),
                row.getTimestamp(3).toInstant(), false), session.hash(), session.account(), session.version());
        if (lifetimes.size() != 1 || !lifetimes.getFirst().validAt(clock.instant())) {
            throw new BusinessException(ErrorCode.SESSION_REVOKED);
        }
    }

    void changePassword(Identity session, String oldPassword, String newPassword) {
        accounts.changePassword(session.account(), session.version(), oldPassword, newPassword, () -> requireCurrent(session));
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
