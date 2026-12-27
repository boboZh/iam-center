package com.iam.admin.bff;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;

@Component
final class BffSessions {
    static final String PREFIX = "session:";
    private static final String REFRESHING = "refresh:";
    // 按 sid 抢占刷新权，并在同一个脚本中复读当前密文、移除可重用的旧令牌。
    private static final DefaultRedisScript<Long> CLAIM = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            if not redis.call('SET', KEYS[2], ARGV[2], 'NX', 'EX', 30) then return 0 end
            redis.call('SET', KEYS[1], ARGV[2], 'EX', 30)
            return 1
            """, Long.class);
    private static final DefaultRedisScript<Long> FINISH = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[2]) ~= ARGV[1] then return 0 end
            redis.call('DEL', KEYS[2])
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            if ARGV[2] == '' then return redis.call('DEL', KEYS[1]) end
            redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
            return 1
            """, Long.class);
    private final StringRedisTemplate redis;
    private final ObjectMapper json;
    private final AdminBffClient client;
    private final JdbcTemplate jdbc;
    private final RefreshTokenStore authority;
    private final Clock clock;
    private final TransactionTemplate viewSnapshot;
    private final SecureRandom random = new SecureRandom();

    BffSessions(StringRedisTemplate redis, ObjectMapper json, AdminBffClient client, JdbcTemplate jdbc,
                RefreshTokenStore authority, Clock clock, PlatformTransactionManager manager) {
        this.redis = redis;
        this.json = json;
        this.client = client;
        this.jdbc = jdbc;
        this.authority = authority;
        this.clock = clock;
        viewSnapshot = new TransactionTemplate(manager);
        viewSnapshot.setReadOnly(true);
        viewSnapshot.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    record Session(String entry, AccessTokenVerifier.Claims claims, String access, String refresh, Instant deadline, String nonce) {
        @Override public String toString() { return "BffSession[REDACTED]"; }
    }

    record View(boolean authenticated, String entry, String role, String display_name, UUID tenant_id, String tenant_name) {}

    record Snapshot(String encoded, Session session) {
        @Override public String toString() { return "Snapshot[REDACTED]"; }
    }

    static boolean authenticatedOrRefreshing(String value) {
        return value != null && (value.startsWith(PREFIX) || value.startsWith(REFRESHING));
    }

    Snapshot read(String cookie) {
        if (cookie == null) throw revoked();
        long end = System.nanoTime() + Duration.ofSeconds(12).toNanos();
        while (System.nanoTime() < end) {
            String value = redis.opsForValue().get(BffBrowser.key(cookie));
            if (value == null || !value.startsWith(REFRESHING)) return new Snapshot(value, decode(cookie, value));
            try {
                Thread.sleep(40);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw BffTransport.unavailable();
            }
        }
        throw BffTransport.unavailable();
    }

    Session refresh(String cookie, Snapshot old, BffTokens tokens) {
        var sid = old.session().claims().sid();
        var keys = List.of(BffBrowser.key(cookie), "iam:bff:admin:flight:" + sid);
        String owner = REFRESHING + BffBrowser.random();
        if (!Long.valueOf(1).equals(redis.execute(CLAIM, keys, old.encoded(), owner))) {
            var latest = read(cookie);
            if (old.encoded().equals(latest.encoded()) || !sid.equals(latest.session().claims().sid())) {
                throw BffTransport.unavailable();
            }
            return latest.session();
        }
        try {
            var updated = tokens.refresh(old.session());
            long ttl = Duration.between(clock.instant(), updated.deadline()).toMillis();
            if (ttl <= 0 || !Long.valueOf(1).equals(redis.execute(FINISH, keys, owner, encode(cookie, updated),
                    Long.toString(ttl)))) throw revoked();
            return updated;
        } catch (RuntimeException failure) {
            // 不确定的兑换结果不可重试。进程中断时占位符自行到期，不恢复旧 RT。
            redis.execute(FINISH, keys, owner, "", "0");
            throw failure;
        }
    }

    void clear(String cookie) {
        if (cookie != null) redis.delete(BffBrowser.key(cookie));
    }

    void requireUnexpiredAccess(Session session) {
        // 仅使用兑换时已验签、随会话认证加密保存的声明。旧签名密钥可能已经退役。
        if (clock.instant().getEpochSecond() >= session.claims().expiresAt()) {
            throw new BusinessException(ErrorCode.TOKEN_EXPIRED);
        }
    }

    View view(Session session) {
        try {
            return viewSnapshot.execute(status -> currentView(session));
        } catch (TransactionException unavailable) {
            throw BffTransport.unavailable();
        }
    }

    private View currentView(Session session) {
        var claims = session.claims();
        // 与管理 API 一致，临时保护只拒绝本次读取。保护、会话和角色必须使用同一快照。
        if (Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_refresh_session s JOIN iam_auth_state_guard g
                    ON g.state_key IN ('iam:account:ver:' || s.account_id, 'iam:tenant:' || s.tenant_id,
                        'iam:membership:' || s.account_id || ':' || s.tenant_id || ':' || s.membership_id)
                    WHERE s.session_id=? AND s.account_id=? AND s.tenant_id IS NOT DISTINCT FROM ?)
                """, Boolean.class, claims.sid(), claims.actor(), claims.tenant()))) {
            throw BffTransport.unavailable();
        }
        authority.requireCurrentSession(claims);
        return jdbc.queryForObject("""
                SELECT a.display_name,a.platform_role,t.tenant_name FROM iam_account a
                LEFT JOIN iam_tenant t ON t.tenant_id=? WHERE a.account_id=?
                """, (row, i) -> new View(true, session.entry(), claims.tenant() == null ? row.getString(2) : "TENANT_ADMIN",
                row.getString(1), claims.tenant(), row.getString(3)), claims.tenant(), claims.actor());
    }

    String create(Session session) {
        String cookie = BffBrowser.random();
        var ttl = Duration.between(clock.instant(), session.deadline());
        if (!ttl.isPositive() || !Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(
                BffBrowser.key(cookie), encode(cookie, session), ttl))) throw BffTransport.unavailable();
        return cookie;
    }

    // 每个随机 Cookie 派生独立的会话密钥。Redis 只持有 Cookie 摘要和认证密文。
    private Cipher cipher(String cookie, int mode, byte[] iv) throws GeneralSecurityException {
        Mac derive = Mac.getInstance("HmacSHA256");
        derive.init(new SecretKeySpec(client.requireClientSecret().getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] key = derive.doFinal(("iam:bff:admin:v1:" + cookie).getBytes(StandardCharsets.US_ASCII));
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return cipher;
    }

    private String encode(String cookie, Session session) {
        try {
            byte[] iv = new byte[12];
            random.nextBytes(iv);
            var encrypted = cipher(cookie, Cipher.ENCRYPT_MODE, iv).doFinal(json.writeValueAsBytes(session));
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(
                    ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array());
        } catch (GeneralSecurityException | IOException failure) {
            throw BffTransport.unavailable();
        }
    }

    Session decode(String cookie, String encoded) {
        if (encoded == null || !encoded.startsWith(PREFIX)) throw revoked();
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(encoded.substring(PREFIX.length()));
            if (bytes.length < 28) throw revoked();
            byte[] iv = java.util.Arrays.copyOf(bytes, 12);
            byte[] plain = cipher(cookie, Cipher.DECRYPT_MODE, iv).doFinal(bytes, 12, bytes.length - 12);
            Session session = json.readValue(plain, Session.class);
            if (!clock.instant().isBefore(session.deadline())) throw revoked();
            return session;
        } catch (GeneralSecurityException | IOException | IllegalArgumentException invalid) {
            throw revoked();
        }
    }

    static BusinessException revoked() { return new BusinessException(ErrorCode.SESSION_REVOKED); }
}
