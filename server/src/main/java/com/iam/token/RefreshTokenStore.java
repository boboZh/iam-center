package com.iam.token;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.AuthStateKey;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.infrastructure.AuthorizationBaseline;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.Assert;

@Component
public final class RefreshTokenStore {
    private static final int IMMEDIATE_REVOCATION_LIMIT = 8;
    private final JdbcTemplate jdbc;
    private final AuthStateTransactions transactions;
    private final OutboxOperations outbox;
    private final SessionAccessTokens access;
    private final Clock clock;
    private final SecurityAudit audit;
    private final SessionAuthority authority;
    private final AccountAccessService accounts;
    private final Duration idleTtl;
    private final Duration absoluteTtl;
    private final SecureRandom random = new SecureRandom();

    RefreshTokenStore(JdbcTemplate jdbc, AuthStateTransactions transactions, OutboxOperations outbox,
                      SessionAccessTokens access, Clock clock, SecurityAudit audit,
                      SessionAuthority authority, AccountAccessService accounts,
                      @Value("${iam.refresh.idle-ttl:7d}") Duration idleTtl,
                      @Value("${iam.refresh.absolute-ttl:30d}") Duration absoluteTtl) {
        Assert.isTrue(idleTtl.toSeconds() > 0 && absoluteTtl.toSeconds() > 0
                && idleTtl.getNano() == 0 && absoluteTtl.getNano() == 0, "会话期限须为正整数秒");
        this.jdbc = jdbc;
        this.transactions = transactions;
        this.outbox = outbox;
        this.access = access;
        this.clock = clock;
        this.audit = audit;
        this.authority = authority;
        this.accounts = accounts;
        this.idleTtl = idleTtl;
        this.absoluteTtl = absoluteTtl;
    }

    /** 只接收服务端认证上下文，sid 由授权流程预分配。 */
    public record Membership(UUID id, long version) {
        public Membership {
            Assert.notNull(id, "Missing membership id");
            Assert.isTrue(version > 0 && version <= 9_007_199_254_740_991L, "Invalid membership version");
        }
    }

    public record NewSession(UUID sid, UUID account, long accountVersion, UUID tenant, Membership membership, String audience,
                             RegisteredClient client, String clientType, Set<String> scopes, String userAgent,
                             Long authenticationSequence, Long authorizationVersion) {
        public NewSession(UUID sid, UUID account, long accountVersion, UUID tenant, Membership membership, String audience,
                          RegisteredClient client, String clientType, Set<String> scopes, String userAgent) {
            this(sid, account, accountVersion, tenant, membership, audience, client, clientType, scopes, userAgent, null, null);
        }

        public NewSession {
            Assert.isTrue((tenant == null) == (membership == null), "Tenant and membership must be paired");
            scopes = Set.copyOf(scopes);
        }
        @Override public String toString() { return "NewSession[sid=" + sid + "]"; }
    }

    public record Tokens(Jwt accessToken, OAuth2RefreshToken refreshToken) {
        @Override public String toString() { return "Tokens[REDACTED]"; }
    }

    /** 同一事务内完成签发和调用方的授权落库。回调只做数据库工作，不能取得 RT 明文。 */
    public Tokens create(NewSession input, Consumer<Jwt> persistAuthorization) {
        return create(input, () -> {}, persistAuthorization);
    }

    /** 授权码入口在同一状态锁及事务内先锁定、复核一次性授权，再创建会话。 */
    public Tokens create(NewSession input, Runnable verifyAuthorization, Consumer<Jwt> persistAuthorization) {
        return create(input, withoutBinding(verifyAuthorization), persistAuthorization, SecurityAudit.deviceInfo(input.userAgent()));
    }

    private static Supplier<UUID> withoutBinding(Runnable verify) {
        return () -> {
            verify.run();
            return null;
        };
    }

    /** 小程序签发和最近租户在同一事务中提交。 */
    public Tokens createMini(NewSession input, Supplier<UUID> verifyBinding) {
        Assert.isTrue("WECHAT_MINI".equals(input.clientType()), "仅适用于小程序");
        return create(input, verifyBinding, jwt -> rememberTenant(input), SecurityAudit.deviceInfo(input.userAgent()));
    }

    /** 浏览器设备类别在授权时已脱敏。兑换来自 BFF，不能使用其 User-Agent 代替。 */
    public Tokens createWeb(NewSession input, String browserDevice, Runnable verifyAuthorization, Consumer<Jwt> persistAuthorization) {
        Assert.isTrue("WEB".equals(input.clientType()), "仅适用于 Web 授权码");
        String device = switch (browserDevice) {
            case "MOBILE", "DESKTOP", "OTHER" -> browserDevice;
            case null, default -> "UNKNOWN";
        };
        return create(input, withoutBinding(verifyAuthorization), jwt -> {
            persistAuthorization.accept(jwt);
            if (!"IAM_ADMIN".equals(input.audience())) rememberTenant(input);
        }, device);
    }

    private Tokens create(NewSession input, Supplier<UUID> verifyAuthorization, Consumer<Jwt> persistAuthorization, String device) {
        UUID sid = input.sid();
        var locks = keys(sid, input.account(), input.tenant(),
                input.membership() == null ? null : input.membership().id(), input.audience());
        Tokens result = transactions.executeWithResult(locks, ordered -> {
            var client = input.client();
            boolean web = "WEB".equals(input.clientType());
            var grant = initialGrant(web);
            if (!client.getAuthorizationGrantTypes().contains(grant) || !client.getScopes().containsAll(input.scopes())
                    || !web && !input.scopes().isEmpty()) {
                throw denied();
            }
            lockClient(client, input.clientType());
            // 回调白名单必须按已锁定的最新登记复核，锁持有到兑换提交。
            UUID bindingId = verifyAuthorization.get();
            Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
            Tokens issued = issueLocked(input, bind(input), device, grant, now, now.plus(absoluteTtl), bindingId);
            persistAuthorization.accept(issued.accessToken());
            enqueue(sid);
            // 保存授权、最近租户及补偿记录都可能等待。截止后不能提交已消费的授权码。
            if (!issued.accessToken().getExpiresAt().isAfter(clock.instant())) {
                throw expiredDuringCreation(sid, client);
            }
            return issued;
        });
        publish(sid);
        return result;
    }

    /** 持有新旧会话及双方授权状态锁，只读取来源会话，切换不会消费或延长原凭证。 */
    public Tokens switchTenant(AccessTokenVerifier.Claims source, UUID target) {
        if ("IAM_ADMIN".equals(source.audience()) || source.tenant() == null) {
            authority.require(source, clock.instant(), false);
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        UUID sid = UUID.randomUUID();
        var candidates = jdbc.query("""
                SELECT id,membership_version FROM iam_account_tenant
                WHERE account_id=? AND tenant_id=? AND status='ACTIVE' AND removed_at IS NULL
                """, (row, i) -> new Membership(row.getObject(1, UUID.class), row.getLong(2)), source.actor(), target);
        if (candidates.size() != 1) {
            authority.require(source, clock.instant(), false);
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        Membership selected = candidates.getFirst();
        var locks = keys(source.sid(), source.actor(), source.tenant(), source.membership(), source.audience());
        locks.addAll(keys(sid, source.actor(), target, selected.id(), source.audience()));
        Tokens result = transactions.executeWithResult(locks, ordered -> {
            var current = authority.require(source, clock.instant(), false);
            var client = new JdbcRegisteredClientRepository(jdbc).findByClientId(source.clientId());
            if (client == null) throw new BusinessException(ErrorCode.SESSION_REVOKED);
            try {
                lockClient(client, source.clientType());
            } catch (OAuth2AuthenticationException inactive) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            boolean web = "WEB".equals(source.clientType());
            var grant = initialGrant(web);
            Set<String> scopes = web ? Set.of("openid") : Set.of();
            var input = new NewSession(sid, source.actor(), source.version(), target, selected, source.audience(), client,
                    source.clientType(), scopes, null, current.authenticationSequence(), null);
            // 与改权一致，先锁目标组织、任职及授权版本，再锁来源会话。同租户切换也须遵守此顺序。
            var baseline = bind(input);
            var original = jdbc.queryForObject("""
                    SELECT absolute_expires_at,authorized_scopes,device_info,wechat_binding_id,authn_seq FROM iam_refresh_session
                    WHERE session_id=? FOR SHARE
                    """, (row, i) -> new SourceSession(row.getTimestamp(1).toInstant(), row.getString(2),
                    row.getString(3), row.getObject(4, UUID.class), row.getLong(5)), source.sid());
            boolean validScopes = web ? "openid".equals(original.scopes())
                    : original.scopes() == null || original.scopes().isBlank();
            if (original.sequence() != baseline.sequence() || !validScopes || !client.getAuthorizationGrantTypes().contains(grant)
                    || !client.getScopes().containsAll(scopes)) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            // 共享锁等待可能跨过 AT 或来源订阅截止时间。
            authority.require(source, clock.instant(), false);
            try {
                Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
                Tokens issued = issueLocked(input, baseline, original.device(), grant, now, original.absolute(), original.bindingId());
                rememberTenant(input);
                enqueue(sid);
                // 写入偏好也可能等待。来源或目标在等待期间失效时，整个事务回滚。
                Instant completed = clock.instant();
                authority.require(source, completed, false);
                authority.loadForIssuance(sid.toString(), source.clientId(), completed, true);
                if (!issued.accessToken().getExpiresAt().isAfter(completed)) {
                    throw new BusinessException(ErrorCode.ACCESS_DENIED);
                }
                return issued;
            } catch (OAuth2AuthenticationException targetDenied) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
        });
        publish(sid);
        return result;
    }

    private static AuthorizationGrantType initialGrant(boolean web) {
        return web ? AuthorizationGrantType.AUTHORIZATION_CODE : new AuthorizationGrantType("urn:iam:wechat-mini");
    }

    private record SourceSession(Instant absolute, String scopes, String device, UUID bindingId, long sequence) {}

    private void rememberTenant(NewSession input) {
        int saved = jdbc.update("""
                INSERT INTO iam_recent_tenant(account_id,product_id,tenant_id,membership_id)
                SELECT ?,id,?,? FROM iam_product WHERE product_code=?
                ON CONFLICT (account_id,product_id) DO UPDATE SET tenant_id=excluded.tenant_id,
                    membership_id=excluded.membership_id,updated_at=clock_timestamp()
                """, input.account(), input.tenant(), input.membership().id(), input.audience());
        if (saved != 1) throw new BusinessException(ErrorCode.ACCESS_DENIED);
    }

    private AuthorizationBaseline bind(NewSession input) {
        long sequence = input.authenticationSequence() == null
                ? AuthorizationBaseline.interactive(jdbc) : input.authenticationSequence();
        return AuthorizationBaseline.bind(jdbc, input.tenant(), input.membership() == null ? null : input.membership().id(),
                input.audience(), sequence, input.authorizationVersion());
    }

    private Tokens issueLocked(NewSession input, AuthorizationBaseline baseline, String device,
                               AuthorizationGrantType grant, Instant now, Instant absolute, UUID bindingId) {
        UUID sid = input.sid();
        var client = input.client();
        Instant idle = idleDeadline(now, absolute);
        // 版本只取自权威行。签名时 AccessTokenCustomizer 再核对角色、状态、guard 和全部版本。
        var principals = jdbc.queryForList("""
                INSERT INTO iam_refresh_session(session_id, account_id, tenant_id, membership_id, client_id, client_type,
                    audience, account_token_version, tenant_version, membership_version, entitlement_version,
                    created_at, idle_expires_at, absolute_expires_at, authorized_scopes, device_info, wechat_binding_id, authn_seq, authz_version)
                SELECT ?, a.account_id, t.tenant_id, m.id, c.client_id, cm.client_type, coalesce(p.product_code,'IAM_ADMIN'),
                       a.account_token_version,t.tenant_version,m.membership_version,e.entitlement_version,?,?,?,?,?,?,?,?
                FROM iam_account a CROSS JOIN oauth2_registered_client c
                JOIN iam_client_metadata cm ON cm.registered_client_id=c.id
                LEFT JOIN iam_product p ON p.id=cm.product_id
                LEFT JOIN iam_tenant t ON t.tenant_id=?
                LEFT JOIN iam_account_tenant m ON m.tenant_id=t.tenant_id AND m.account_id=a.account_id
                    AND m.id=? AND m.membership_version=? AND m.status='ACTIVE' AND m.removed_at IS NULL
                LEFT JOIN iam_tenant_subscription e ON e.tenant_id=t.tenant_id AND e.product_id=p.id
                WHERE a.account_id=? AND a.account_token_version=? AND c.id=?
                  AND coalesce(p.product_code,'IAM_ADMIN')=?
                  AND (?::uuid IS NULL OR m.id IS NOT NULL) AND (p.id IS NULL OR e.id IS NOT NULL)
                RETURNING (SELECT coalesce(username,phone) FROM iam_account WHERE account_id=?)
                """, String.class, sid, Timestamp.from(now), Timestamp.from(idle), Timestamp.from(absolute),
                String.join(" ", input.scopes().stream().sorted().toList()), device, bindingId, baseline.sequence(),
                baseline.version() == 0 ? null : baseline.version(), input.tenant(), input.membership() == null ? null : input.membership().id(),
                input.membership() == null ? null : input.membership().version(),
                input.account(), input.accountVersion(), client.getId(), input.audience(),
                input.tenant(), input.account());
        if (principals.size() != 1) {
            throw denied();
        }
        Jwt jwt;
        try {
            jwt = access.issue(client, principals.getFirst(), sid, input.tenant(), input.scopes(), grant);
        } catch (Rs256JwtEncoder.ExpiredAccessToken expired) {
            throw expiredDuringCreation(sid, client);
        }
        if (!jwt.getExpiresAt().isAfter(clock.instant())) {
            throw expiredDuringCreation(sid, client);
        }
        var refresh = issue(sid, now, idle);
        return new Tokens(jwt, refresh);
    }

    private BusinessException expiredDuringCreation(UUID sid, RegisteredClient client) {
        // 在创建事务回滚前按真实时间复核订阅截止，与刷新跨期的拒绝原因一致。
        authority.loadForIssuance(sid.toString(), client.getClientId(), clock.instant(), true);
        return new BusinessException(ErrorCode.SESSION_REVOKED);
    }

    public Tokens refreshMini(String raw, RegisteredClient client) {
        return rotate(raw, client, "WECHAT_MINI");
    }

    /** 小程序入口发现产品停用时仍处理归属匹配的重放。正常轮换在锁内复核实时授权。 */
    public Tokens refreshMini(String raw, RegisteredClient client, boolean productActive) {
        return rotate(raw, client, "WECHAT_MINI", productActive);
    }

    private record Owner(UUID sid, UUID account, UUID tenant, UUID membership, Long memberVersion, String audience) {}
    private record Current(String principal, String scopes, Instant idle, Instant absolute,
                           Instant issued, Instant expiry, boolean consumed, boolean revoked) {}

    // 归属尚未确认时只记录固定目标和错误码，调用方负责抛出或转为 OAuth 错误。
    BusinessException auditedRejection(ErrorCode reason) {
        try {
            return audit.execute(null, null, "REFRESH", "iam_refresh_token", () -> {
                throw new BusinessException(reason);
            });
        } catch (BusinessException rejected) {
            return rejected;
        }
    }

    Tokens rotate(String raw, RegisteredClient client, String type) {
        return rotate(raw, client, type, true);
    }

    private Tokens rotate(String raw, RegisteredClient client, String type, boolean productActive) {
        AuthStateTransactions.requireOutsideTransaction();
        String digest = SessionDigest.hash(raw);
        // 锁外查询只定位锁集合。不能据此决定是否允许刷新。
        List<Owner> owners;
        try {
            owners = jdbc.query("""
                    SELECT s.session_id,s.account_id,s.tenant_id,s.membership_id,s.membership_version,s.audience
                    FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                    WHERE r.token_hash=? AND s.client_id=? AND s.client_type=?
                    """, (row, i) -> new Owner(row.getObject(1, UUID.class), row.getObject(2, UUID.class),
                    row.getObject(3, UUID.class), row.getObject(4, UUID.class), row.getObject(5, Long.class),
                    row.getString(6)), digest, client.getClientId(), type);
        } catch (DataAccessException unavailable) {
            throw auditedRejection(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        if (owners.isEmpty()) {
            throw auditedRejection(productActive ? ErrorCode.INVALID_TOKEN : ErrorCode.ACCESS_DENIED);
        }
        var owner = owners.getFirst();
        return audit.execute(owner.account(), owner.tenant(), "REFRESH", owner.sid().toString(), () -> {
            // 旧租户会话缺关系，在计算锁集合之前拒绝。平台会话两者都为空。
            if ((owner.tenant() == null) != (owner.membership() == null)) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            var locks = keys(owner.sid(), owner.account(), owner.tenant(), owner.membership(), owner.audience());
            Tokens result;
            try {
                result = transactions.executeWithResult(locks,
                        ordered -> rotateLocked(owner, digest, client, type, productActive));
            } catch (OAuth2AuthenticationException rejected) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            // 此时独立的数据库事务已提交并释放连接。抛出协议错误不会回滚撤销。
            publish(owner.sid());
            if (result == null) {
                throw new BusinessException(ErrorCode.REFRESH_REPLAY_DETECTED);
            }
            return result;
        });
    }

    private Tokens rotateLocked(Owner owner, String digest, RegisteredClient client, String type, boolean productActive) {
        UUID sid = owner.sid();
        var rows = jdbc.query("""
                SELECT coalesce(a.username,a.phone),s.authorized_scopes,s.idle_expires_at,s.absolute_expires_at,
                       r.issued_at,r.expires_at,r.consumed_at IS NOT NULL,
                       s.status<>'ACTIVE' OR r.revoked_at IS NOT NULL
                FROM iam_refresh_session s JOIN iam_refresh_token r USING(session_id)
                JOIN iam_account a USING(account_id)
                WHERE s.session_id=? AND r.token_hash=? AND s.client_id=? AND s.client_type=?
                  AND s.account_id=? AND s.tenant_id IS NOT DISTINCT FROM ? AND s.audience=?
                  AND s.membership_id IS NOT DISTINCT FROM ? AND s.membership_version IS NOT DISTINCT FROM ?
                FOR UPDATE OF s,r
                """, (row, i) -> new Current(row.getString(1), row.getString(2), row.getTimestamp(3).toInstant(),
                row.getTimestamp(4).toInstant(), row.getTimestamp(5).toInstant(), row.getTimestamp(6).toInstant(),
                row.getBoolean(7), row.getBoolean(8)), sid, digest, client.getClientId(), type,
                owner.account(), owner.tenant(), owner.audience(), owner.membership(), owner.memberVersion());
        if (rows.size() != 1) {
            throw denied();
        }
        Current current = rows.getFirst();
        // 归属已复核。历史哈希即使早已过期也必须先识别重放。
        if (current.consumed()) {
            revoke(sid, "REFRESH_REPLAY");
            return null;
        }
        if (!productActive) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        lockClient(client, type);
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        if (current.revoked() || now.isBefore(current.issued()) || !now.isBefore(current.expiry())
                || !now.isBefore(current.idle()) || !now.isBefore(current.absolute())) {
            throw denied();
        }
        Set<String> scopes = current.scopes() == null || current.scopes().isBlank()
                ? Set.of() : Set.of(current.scopes().split(" "));
        if (!client.getScopes().containsAll(scopes) || "WECHAT_MINI".equals(type) && !scopes.isEmpty()) {
            throw denied();
        }
        // 不同实例的 idle 配置可能不同。与 Redis 的单调写入规则一致，续期不能缩短已发布的期限。
        Instant candidate = idleDeadline(now, current.absolute());
        Instant idle = candidate.isAfter(current.idle()) ? candidate : current.idle();
        // 旧期限已通过校验。AT 按续期后的期限签发，签发器在消费前复核所有授权和初始版本。
        int extended = jdbc.update("""
                UPDATE iam_refresh_session SET last_refresh_at=?,idle_expires_at=?
                WHERE session_id=? AND status='ACTIVE'
                """, Timestamp.from(now), Timestamp.from(idle), sid);
        if (extended != 1) {
            throw denied();
        }
        Jwt jwt;
        try {
            jwt = access.issue(client, current.principal(), sid, owner.tenant(), scopes, AuthorizationGrantType.REFRESH_TOKEN);
        } catch (Rs256JwtEncoder.ExpiredAccessToken expired) {
            throw expiredDuringSigning(sid, client, current, clock.instant());
        }
        Instant consumptionTime = clock.instant();
        if (!jwt.getExpiresAt().isAfter(consumptionTime)) {
            throw expiredDuringSigning(sid, client, current, consumptionTime);
        }
        int consumed = jdbc.update("""
                UPDATE iam_refresh_token SET consumed_at=?
                WHERE token_hash=? AND session_id=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?
                """, Timestamp.from(now), digest, sid, Timestamp.from(consumptionTime));
        if (consumed != 1) {
            throw denied();
        }
        var next = issue(sid, now, idle);
        enqueue(sid);
        return new Tokens(jwt, next);
    }

    private OAuth2AuthenticationException expiredDuringSigning(UUID sid, RegisteredClient client,
                                                              Current current, Instant now) {
        // 仅签发跨过截止时间时，在原事务和状态锁内复核原因。旧 RT 或会话失效仍优先拒绝。
        if (now.isBefore(current.expiry()) && now.isBefore(current.idle()) && now.isBefore(current.absolute())) {
            authority.loadForIssuance(sid.toString(), client.getClientId(), now, true);
        }
        return denied();
    }

    public void logout(AccessTokenVerifier.Claims claims) {
        UUID membership = claims.membership();
        if (claims.tenant() != null && "IAM_ADMIN".equals(claims.audience())) {
            // 租户管理 AT 沿用原形状，锁键只能从已验证的 sid 解析。
            membership = jdbc.queryForList("""
                    SELECT membership_id FROM iam_refresh_session
                    WHERE session_id=? AND account_id=? AND tenant_id=? AND audience='IAM_ADMIN'
                      AND membership_id IS NOT NULL
                    """, UUID.class, claims.sid(), claims.actor(), claims.tenant()).stream().findFirst()
                    .orElseThrow(() -> new BusinessException(ErrorCode.SESSION_REVOKED));
        }
        var locks = keys(claims.sid(), claims.actor(), claims.tenant(), membership, claims.audience());
        transactions.execute(locks, ordered -> {
            authority.require(claims, clock.instant(), false);
            revoke(claims.sid(), "LOGOUT");
        });
        publish(claims.sid());
    }

    public void logoutAll(AccessTokenVerifier.Claims claims) {
        // change 的第一阶段保证账号 guard 唯一，第二阶段核对其归属。仍须核验其他所有 guard。
        accounts.logoutAll(claims.actor(), claims.version(), () -> authority.require(claims, clock.instant(), true));
    }

    /** 在计入已认证账号的改密额度前核对实时状态，保留写保护期间的两次复核。 */
    public void requireCurrentSession(AccessTokenVerifier.Claims claims) {
        authority.require(claims, clock.instant(), false);
    }

    public void changePassword(AccessTokenVerifier.Claims claims, String oldPassword, String newPassword) {
        accounts.changePassword(claims.actor(), claims.version(), oldPassword, newPassword,
                () -> authority.require(claims, clock.instant(), true));
    }

    /** 关系键已受保护。按与全局退出相同的顺序加锁，所有家族及其补偿记录随成员变更提交。 */
    public List<UUID> revokeMembership(UUID membership, UUID account, UUID tenant, boolean removed) {
        Assert.state(TransactionSynchronizationManager.isActualTransactionActive(),
                "Membership revocation requires a transaction");
        List<UUID> sessions = jdbc.queryForList("""
                SELECT session_id FROM iam_refresh_session
                WHERE membership_id=? AND account_id=? AND tenant_id=? AND status='ACTIVE'
                ORDER BY session_id FOR UPDATE
                """, UUID.class, membership, account, tenant);
        return revokeLocked(sessions, removed ? "MEMBERSHIP_REMOVED" : "MEMBERSHIP_DISABLED");
    }

    List<UUID> revokeLocked(List<UUID> sessions, String reason) {
        if (sessions.isEmpty()) return sessions;
        Object[] locked = sessions.toArray();
        Timestamp now = Timestamp.from(clock.instant());
        jdbc.update("""
                UPDATE iam_refresh_session SET status='REVOKED',revoked_at=?,revoke_reason=?
                WHERE session_id=ANY(?::uuid[]) AND status='ACTIVE'
                """, now, reason, new SqlArrayValue("uuid", locked));
        jdbc.update("""
                UPDATE iam_refresh_token SET revoked_at=?
                WHERE session_id=ANY(?::uuid[]) AND revoked_at IS NULL
                """, now, new SqlArrayValue("uuid", locked));
        // 独立语句读取两次更新后的结果，包含已消费的历史 RT。
        int complete = jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session s
                WHERE s.session_id=ANY(?::uuid[]) AND s.status='REVOKED'
                  AND NOT EXISTS (SELECT FROM iam_refresh_token r
                                  WHERE r.session_id=s.session_id AND r.revoked_at IS NULL)
                """, Integer.class, new SqlArrayValue("uuid", locked));
        if (complete != sessions.size()) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        int queued = jdbc.update("""
                INSERT INTO iam_auth_state_outbox(state_key,next_retry_at)
                SELECT 'iam:session:state:' || sid::text, clock_timestamp()+interval '2 seconds'
                FROM unnest(?::uuid[]) AS locked(sid) ORDER BY sid
                ON CONFLICT (state_key) DO UPDATE SET next_retry_at=excluded.next_retry_at,
                    updated_at=clock_timestamp(), retry_count=0, last_error=NULL, guard_id=NULL
                """, new SqlArrayValue("uuid", locked));
        Assert.state(queued == sessions.size(), "会话补偿记录写入失败");
        return sessions;
    }

    public void publishRevocations(List<UUID> sessions) {
        AuthStateTransactions.requireOutsideTransaction();
        // 大批量撤销仅同步尝试首批，其余与发布失败的会话均由 Outbox 定时重试。
        sessions.stream().limit(IMMEDIATE_REVOCATION_LIMIT).forEach(this::publish);
    }

    private void revoke(UUID sid, String reason) {
        Timestamp now = Timestamp.from(clock.instant());
        // 撤销会话
        jdbc.update("""
                UPDATE iam_refresh_session SET status='REVOKED',revoked_at=?,revoke_reason=?
                WHERE session_id=? AND status='ACTIVE'
                """, now, reason, sid);
        // 撤销会话的RT
        jdbc.update("UPDATE iam_refresh_token SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL", now, sid);
        // 检查撤销是否完整
        boolean complete = jdbc.queryForObject("""
                SELECT status='REVOKED' AND NOT EXISTS (
                    SELECT FROM iam_refresh_token WHERE session_id=? AND revoked_at IS NULL)
                FROM iam_refresh_session WHERE session_id=?
                """, Boolean.class, sid, sid);
        if (!complete) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        enqueue(sid);
    }

    private void lockClient(RegisteredClient client, String type) {
        var ids = jdbc.queryForList("""
                SELECT c.id FROM oauth2_registered_client c
                JOIN iam_client_metadata cm ON cm.registered_client_id=c.id
                WHERE c.id=? AND c.client_id=? AND cm.client_type=?
                  AND c.client_secret IS NOT DISTINCT FROM ?
                FOR SHARE OF c,cm
                """, String.class, client.getId(), client.getClientId(), type, client.getClientSecret());
        if (ids.size() != 1) {
            throw denied();
        }
    }

    private static List<String> keys(UUID sid, UUID account, UUID tenant, UUID membership, String audience) {
        var keys = new ArrayList<String>();
        keys.add("iam:session:state:" + sid);
        keys.add("iam:account:ver:" + account);
        if (tenant != null) {
            keys.add("iam:tenant:" + tenant);
            keys.add(AuthStateKey.membership(account, tenant, membership).value());
            if (!"IAM_ADMIN".equals(audience)) {
                keys.add("iam:entitlement:" + tenant + ":" + audience);
            }
        }
        return keys;
    }

    private Instant idleDeadline(Instant now, Instant absolute) {
        Instant idle = now.plus(idleTtl);
        return idle.isBefore(absolute) ? idle : absolute;
    }

    private OAuth2RefreshToken issue(UUID sid, Instant now, Instant idle) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        int inserted = jdbc.update("""
                INSERT INTO iam_refresh_token(token_hash,session_id,issued_at,expires_at) VALUES (?,?,?,?)
                """, SessionDigest.hash(raw), sid, Timestamp.from(now), Timestamp.from(idle));
        Assert.state(inserted == 1, "刷新凭证写入失败");
        return new OAuth2RefreshToken(raw, now, idle);
    }

    private void enqueue(UUID sid) {
        int queued = jdbc.update("""
                INSERT INTO iam_auth_state_outbox(state_key,next_retry_at)
                VALUES (?,clock_timestamp()+interval '2 seconds')
                ON CONFLICT (state_key) DO UPDATE SET next_retry_at=excluded.next_retry_at,
                    updated_at=clock_timestamp(), retry_count=0, last_error=NULL, guard_id=NULL
                """, "iam:session:state:" + sid);
        Assert.state(queued == 1, "会话补偿记录写入失败");
    }

    private void publish(UUID sid) {
        try {
            outbox.retry("iam:session:state:" + sid);
        } catch (BusinessException | DataAccessException | TransactionException pending) {
            // 已提交的会话不能重建，后台按最新状态重试。
        }
    }

    private static OAuth2AuthenticationException denied() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
