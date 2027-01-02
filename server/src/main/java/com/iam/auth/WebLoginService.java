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
    private final SmsPhoneVerifyProvider sms;
    private final Clock clock;
    // 未命中账号也执行相同的密码核验，避免省略密码哈希计算形成明显的账号探测信号。
    private final String dummy;

    WebLoginService(JdbcTemplate jdbc, AccountPasswordEncoder passwords, TenantAuthorizationFlow flow,
                    PortalFlowStore pending, PortalSession portal, LoginFailures failures, Clock clock,
                    SmsPhoneVerifyProvider sms) {
        this.jdbc = jdbc;
        this.passwords = passwords;
        this.flow = flow;
        this.pending = pending;
        this.portal = portal;
        this.failures = failures;
        this.sms = sms;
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

    Result loginByPassword(PortalFlowStore.Snapshot snapshot, String identifier, String password, String ip, AuditIdentity identity) {
        var client = pending.loginClient(snapshot);
        Account account = verifyPassword(client.entry() == TenantAuthorizationFlow.Entry.BUSINESS, identifier, password, ip, identity);
        return authorize(snapshot, client, account, PortalFlowStore.Source.PASSWORD);
    }

    Result loginBySms(PortalFlowStore.Snapshot snapshot, String phone, String code, String ip, AuditIdentity identity) {
        var client = pending.businessLoginClient(snapshot);
        var context = new SmsContext(SmsPurpose.LOGIN, phone, SessionDigest.hash(snapshot.cookie()), null);
        return authorize(snapshot, client, verifySms(context, code, ip, identity), PortalFlowStore.Source.SMS_CODE);
    }

    PortalSession.Created workspace(String phone, String credential, boolean smsLogin, String hash, String ip,
                                    AuditIdentity identity, java.time.Instant deadline) {
        Account account = smsLogin
                ? verifySms(new SmsContext(SmsPurpose.LOGIN, phone, hash, null), credential, ip, identity)
                : verifyPassword(true, phone, credential, ip, identity);
        if (!jdbc.queryForObject("SELECT account_type='PERSONAL' FROM iam_account WHERE account_id=?",
                Boolean.class, account.id())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return portal.create(account.id(), account.version(), deadline,
                smsLogin ? PortalFlowStore.Source.SMS_CODE : PortalFlowStore.Source.PASSWORD);
    }

    private Account verifySms(SmsContext context, String code, String ip, AuditIdentity identity) {
        // 先按标准化手机号和来源限流，验码成功前不查账号。
        var keys = failures.keys("sms:" + context.phone(), ip);
        failures.check(keys);
        String verified;
        try {
            verified = sms.verify(context, code);
        } catch (BusinessException failure) {
            if (failure.code() == ErrorCode.INVALID_CREDENTIALS) failures.failed(keys);
            throw failure;
        }
        Account account = findAccount(true, verified);
        if (account == null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        if (!active(account)) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        identity.actor = account.id();
        failures.check(keys);
        return account;
    }

    private Account verifyPassword(boolean phone, String identifier, String password,
                                   String ip, AuditIdentity identity) {
        String normalized;
        try {
            normalized = phone ? InputNormalizer.phone(identifier) : InputNormalizer.username(identifier);
            // PostgreSQL text 不接受 NUL，孤立代理项经 JDBC 编码会被替换。
            if (normalized.indexOf(0) >= 0 || !StandardCharsets.UTF_8.newEncoder().canEncode(normalized)) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
        } catch (BusinessException invalid) {
            rejectIdentifier(identifier, ip);
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        Account account = findAccount(phone, normalized);
        var keys = failures.keys(account == null ? normalized : account.id().toString(), ip);
        failures.check(keys);
        // 无密码和未知账号执行相同的核验、限流和拒绝流程，替代哈希永远不能授权。
        boolean hasPassword = account != null && account.hash() != null;
        boolean correct = passwords.matches(password, hasPassword ? account.hash() : dummy);
        if (!hasPassword || !correct || !active(account)) {
            failures.failed(keys);
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        identity.actor = account.id();
        // 并发失败达到阈值后，本次请求也不能绕过窗口。
        failures.check(keys);
        return account;
    }

    private Account findAccount(boolean phone, String normalized) {
        var matches = jdbc.query("SELECT account_id,account_token_version,password_hash,status,must_change_password,platform_role "
                + "FROM iam_account WHERE " + (phone ? "phone" : "username") + "=?",
                (row, i) -> new Account(row.getObject(1, UUID.class), row.getLong(2), row.getString(3),
                        "ACTIVE".equals(row.getString(4)), row.getBoolean(5), row.getString(6)), normalized);
        return matches.isEmpty() ? null : matches.getFirst();
    }

    private static boolean active(Account account) {
        return account != null && account.active();
    }

    // 只有凭证核验通过才进入授权。select 再次检查账号版本、入口、成员关系和订阅。
    private Result authorize(PortalFlowStore.Snapshot snapshot, TenantAuthorizationFlow.Client client,
                             Account account, PortalFlowStore.Source source) {
        var selection = flow.select(account.id(), account.version(), client, null);
        String next = "CONTINUE";
        if (client.entry() != TenantAuthorizationFlow.Entry.BUSINESS && account.change()) {
            if ("PLATFORM_SUPER_ADMIN".equals(account.role())) throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            next = "CHANGE_PASSWORD";
        }
        var value = new PortalFlowStore.Pending(snapshot.pending().parameters(), account.id(), account.version(),
                next, selection.tenant(), selection.fallback(), snapshot.pending().expiresAt(), source);
        var created = "CONTINUE".equals(next)
                ? portal.create(account.id(), account.version(), value.expiresAt(), source)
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
        var created = portal.create(saved.account(), saved.version(), saved.expiresAt(), saved.source());
        pending.rotate(snapshot, created, value);
        return new Result(created, value, selection.choices());
    }

    private void requireUnexpired(PortalFlowStore.Pending saved) {
        if (!clock.instant().isBefore(saved.expiresAt())) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
    }
}
