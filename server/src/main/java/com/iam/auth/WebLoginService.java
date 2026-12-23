package com.iam.auth;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
final class WebLoginService {
    private final JdbcTemplate jdbc;
    private final AccountPasswordEncoder passwords;
    private final TenantAuthorizationFlow flow;
    private final PortalFlowStore pending;
    private final PortalSession portal;
    private final LoginFailures failures;
    private final Clock clock;
    // 未命中账号也执行相同的密码核验，避免省略密码哈希计算形成明显的账号探测信号。
    private final String dummy;

    WebLoginService(JdbcTemplate jdbc, AccountPasswordEncoder passwords, TenantAuthorizationFlow flow,
                    PortalFlowStore pending, PortalSession portal, LoginFailures failures, Clock clock) {
        this.jdbc = jdbc;
        this.passwords = passwords;
        this.flow = flow;
        this.pending = pending;
        this.portal = portal;
        this.failures = failures;
        this.clock = clock;
        this.dummy = passwords.encode(AccountPasswordPolicy.PERSONAL, AccountPasswordPolicy.PERSONAL.generate());
    }

    record Result(PortalSession.Created created, PortalFlowStore.Pending pending, List<TenantAuthorizationFlow.Choice> choices) {
        @Override public String toString() { return "WebLogin.Result[REDACTED]"; }
    }
    private record Account(UUID id, long version, String hash, boolean active, boolean change, String role) {}

    /** 每次请求独立使用。只在凭证已核实后设置，供后续授权拒绝审计使用。 */
    static final class AuditIdentity {
        private UUID actor;

        UUID actor() { return actor; }
    }

    Result login(PortalFlowStore.Snapshot snapshot, String identifier, String password, String ip, AuditIdentity identity) {
        if (!"LOGIN".equals(snapshot.pending().next())) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        var client = flow.request(snapshot.pending().parameters());
        String normalized;
        boolean phone;
        try {
            normalized = InputNormalizer.phone(identifier);
            phone = true;
        } catch (BusinessException invalidPhone) {
            if (client.entry() == TenantAuthorizationFlow.Entry.BUSINESS) {
                rejectIdentifier(identifier, ip);
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            try {
                normalized = InputNormalizer.username(identifier);
                // PostgreSQL text 不接受 NUL，孤立代理项经 JDBC 编码会被替换。
                if (normalized.indexOf(0) >= 0 || !StandardCharsets.UTF_8.newEncoder().canEncode(normalized)) {
                    throw new BusinessException(ErrorCode.INVALID_REQUEST);
                }
            } catch (BusinessException invalidUsername) {
                rejectIdentifier(identifier, ip);
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            phone = false;
        }
        var matches = jdbc.query("SELECT account_id,account_token_version,password_hash,status,must_change_password,platform_role "
                + "FROM iam_account WHERE " + (phone ? "phone" : "username") + "=?",
                (row, i) -> new Account(row.getObject(1, UUID.class), row.getLong(2), row.getString(3),
                        "ACTIVE".equals(row.getString(4)), row.getBoolean(5), row.getString(6)), normalized);
        Account account = matches.isEmpty() ? null : matches.getFirst();
        var keys = failures.keys(account == null ? normalized : account.id().toString(), ip);
        failures.check(keys);
        boolean correct = passwords.matches(password, account == null ? dummy : account.hash());
        if (!correct || account == null || !account.active()) {
            failures.failed(keys);
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        identity.actor = account.id();
        // 并发失败达到阈值后，本次请求也不能绕过窗口。
        failures.check(keys);
        var selection = flow.select(account.id(), account.version(), client, null);
        String next = "CONTINUE";
        if (client.entry() != TenantAuthorizationFlow.Entry.BUSINESS && account.change()) {
            if ("PLATFORM_SUPER_ADMIN".equals(account.role())) throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            next = "CHANGE_PASSWORD";
        } else if (client.entry() == TenantAuthorizationFlow.Entry.TENANT && selection.tenant() == null) {
            next = "CONFIRM_TENANT";
        }
        var value = new PortalFlowStore.Pending(snapshot.pending().parameters(), account.id(), account.version(),
                next, selection.tenant(), selection.fallback(), snapshot.pending().expiresAt(), PortalFlowStore.Source.PASSWORD);
        var created = "CONTINUE".equals(next)
                ? portal.create(account.id(), account.version(), value.expiresAt())
                : PortalFlowStore.fresh(null);
        pending.rotate(snapshot, created, value);
        return new Result(created, value, selection.choices());
    }

    private void rejectIdentifier(String identifier, String ip) {
        var keys = failures.keys(identifier.trim().toLowerCase(java.util.Locale.ROOT), ip);
        failures.check(keys);
        passwords.matches("unused", dummy);
        failures.failed(keys);
    }

    Result confirm(PortalFlowStore.Snapshot snapshot, UUID tenant, AuditIdentity auditIdentity) {
        var saved = snapshot.pending();
        if (!"CONFIRM_TENANT".equals(saved.next()) || saved.account() == null || saved.version() == null) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        auditIdentity.actor = saved.account();
        var client = flow.request(saved.parameters());
        if (client.entry() != TenantAuthorizationFlow.Entry.TENANT) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        var selection = flow.select(saved.account(), saved.version(), client, tenant);
        Boolean change = jdbc.queryForObject("SELECT must_change_password FROM iam_account WHERE account_id=?", Boolean.class, saved.account());
        if (!Boolean.FALSE.equals(change)) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        var value = new PortalFlowStore.Pending(saved.parameters(), saved.account(), saved.version(),
                "CONTINUE", tenant, false, saved.expiresAt(), saved.source());
        if (saved.source() == PortalFlowStore.Source.SSO) {
            // 确认租户只推进原 SSO 的授权步骤，不能重新起算绝对期限。
            var identity = new PortalSession.Identity(saved.account(), saved.version(), SessionDigest.hash(snapshot.cookie()));
            portal.requireLive(identity);
            requireUnexpired(saved);
            pending.update(snapshot, value);
            return new Result(new PortalSession.Created(snapshot.cookie(), identity), value, selection.choices());
        }
        if (saved.source() != PortalFlowStore.Source.PASSWORD) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        requireUnexpired(saved);
        var created = portal.create(saved.account(), saved.version(), saved.expiresAt());
        pending.rotate(snapshot, created, value);
        return new Result(created, value, selection.choices());
    }

    private void requireUnexpired(PortalFlowStore.Pending saved) {
        if (!clock.instant().isBefore(saved.expiresAt())) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
    }
}
