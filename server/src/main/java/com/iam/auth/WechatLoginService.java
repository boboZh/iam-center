package com.iam.auth;

import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import com.iam.audit.SecurityAudit;
import com.iam.auth.WechatBindingTickets.Context;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.WechatCodeExchange;
import com.iam.identity.WechatIdentities;
import com.iam.token.RefreshTokenStore;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.stereotype.Component;

@Component
final class WechatLoginService {
    private final WechatRegistrations registrations;
    private final WechatCodeExchange exchange;
    private final WechatIdentities identities;
    private final WechatBindingTickets tickets;
    private final TenantAuthorizationFlow flow;
    private final RefreshTokenStore sessions;
    private final JdbcTemplate jdbc;
    private final SecurityAudit audit;
    private final LoginFailures failures;

    WechatLoginService(WechatRegistrations registrations, WechatCodeExchange exchange, WechatIdentities identities,
                       WechatBindingTickets tickets, TenantAuthorizationFlow flow, RefreshTokenStore sessions,
                       JdbcTemplate jdbc, SecurityAudit audit, LoginFailures failures) {
        this.registrations = registrations;
        this.exchange = exchange;
        this.identities = identities;
        this.tickets = tickets;
        this.flow = flow;
        this.sessions = sessions;
        this.jdbc = jdbc;
        this.audit = audit;
        this.failures = failures;
    }

    record Result(RefreshTokenStore.Tokens tokens, boolean fallback) {}

    Result login(String clientId, String code, String ip, String agent) {
        var source = failures.source(ip);
        failures.checkSource(source);
        var client = registrations.requireActiveProduct(clientId);
        var mapping = client.mapping();
        String openid;
        try {
            openid = exchange.openid(registrations.app(mapping), code);
        } catch (BusinessException failure) {
            if (failure.code() == ErrorCode.INVALID_CREDENTIALS) failures.failed(source);
            throw failure;
        }
        var context = new Context(mapping, openid);
        var owner = identities.binding(mapping.appId(), openid);
        if (owner.isEmpty()) {
            registrations.requireCurrent(mapping);
            throw BusinessException.unbound(tickets.issue(context));
        }
        var binding = owner.get();
        var account = binding.account();
        AuthFailureAudit.authenticated(account);
        var keys = failures.keys(account.toString(), ip);
        failures.check(keys);
        try {
            return issue(client, account, agent, "WECHAT_LOGIN", () -> {
                if (identities.binding(mapping.appId(), openid).filter(binding::equals).isEmpty()) {
                    throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
                }
                return binding.id();
            });
        } catch (BusinessException failure) {
            if (failure.code() == ErrorCode.ACCOUNT_DISABLED || failure.code() == ErrorCode.INVALID_CREDENTIALS) {
                failures.failed(keys);
            }
            throw failure;
        }
    }

    Result issue(WechatRegistrations.Client client, UUID account, String agent, String action, Supplier<UUID> verifyIdentity) {
        var versions = jdbc.queryForList("""
                SELECT account_token_version FROM iam_account
                WHERE account_id=? AND status='ACTIVE' AND account_type='PERSONAL'
                """, Long.class, account);
        if (versions.isEmpty()) throw new BusinessException(ErrorCode.ACCOUNT_DISABLED);
        long version = versions.getFirst();
        var mapping = client.mapping();
        var business = new TenantAuthorizationFlow.Client(client.registration(), mapping.productId(),
                mapping.productCode(), TenantAuthorizationFlow.Entry.BUSINESS, Set.of());
        var selected = flow.select(account, version, business, null);
        var input = new RefreshTokenStore.NewSession(UUID.randomUUID(), account, version, selected.tenant(),
                selected.membership(), mapping.productCode(), client.registration(), "WECHAT_MINI", Set.of(), agent);
        return audit.execute(account, selected.tenant(), action, account.toString(), () -> {
            try {
                var tokens = sessions.createMini(input, () -> {
                    registrations.requireCurrent(mapping);
                    // 与管理员解绑保持账号行、身份行的锁序。首绑复核的手机号和角色也须稳定到提交。
                    var locked = jdbc.queryForList("""
                            SELECT account_id FROM iam_account
                            WHERE account_id=? AND account_token_version=? AND status='ACTIVE' AND account_type='PERSONAL'
                            FOR SHARE
                            """, UUID.class, account, version);
                    if (locked.isEmpty()) throw new BusinessException(ErrorCode.SESSION_REVOKED);
                    UUID bindingId = verifyIdentity.get();
                    // 锁集合来自预选租户。等待期间若默认租户已变，不能按旧锁签发或覆盖新偏好。
                    var current = flow.select(account, version, business, null);
                    if (!current.tenant().equals(selected.tenant()) || !current.membership().equals(selected.membership())
                            || current.fallback() != selected.fallback()) {
                        throw new BusinessException(ErrorCode.ACCESS_DENIED);
                    }
                    return bindingId;
                });
                return new Result(tokens, selected.fallback());
            } catch (OAuth2AuthenticationException denied) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
        });
    }
}
