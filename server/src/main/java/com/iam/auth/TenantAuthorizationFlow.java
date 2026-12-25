package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

/** 入口只取自已注册客户端与已校验的 scope；浏览器不能指定产品或账号。 */
@Component
final class TenantAuthorizationFlow {
    private static final Set<String> PARAMETERS = Set.of("client_id", "redirect_uri", "response_type", "scope",
            "state", "nonce", "code_challenge", "code_challenge_method");
    private final JdbcTemplate jdbc;
    private final Clock clock;

    TenantAuthorizationFlow(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    enum Entry {
        BUSINESS("PERSONAL"), PLATFORM("PLATFORM"), TENANT("TENANT_ADMIN");

        final String accountType;

        Entry(String accountType) {
            this.accountType = accountType;
        }
    }
    record Client(RegisteredClient registration, UUID product, String audience, Entry entry, Set<String> scopes) {}
    record Choice(UUID tenant_id, String tenant_name) {}
    record Selection(UUID tenant, boolean fallback, List<Choice> choices) {}

    Client request(Map<String, String> parameters) {
        if (!parameters.keySet().equals(PARAMETERS) || parameters.values().stream().anyMatch(v -> v == null || v.isBlank())
                || !"code".equals(parameters.get("response_type")) || parameters.get("state").length() > 500
                || !"S256".equals(parameters.get("code_challenge_method"))
                || !parameters.get("code_challenge").matches("[A-Za-z0-9_-]{43}")) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        Client client = client(parameters.get("client_id"), parameters.get("scope"));
        String redirect = parameters.get("redirect_uri");
        if (redirect.length() > 1000 || !client.registration().getRedirectUris().contains(redirect)) {
            throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
        }
        return client;
    }

    Client client(String clientId, String scope) {
        RegisteredClient registered = new JdbcRegisteredClientRepository(jdbc).findByClientId(clientId);
        if (registered == null || !registered.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC))
                || !registered.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || !registered.getClientSettings().isRequireProofKey()) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        var products = jdbc.query("""
                SELECT cm.product_id,p.product_code FROM iam_client_metadata cm
                LEFT JOIN iam_product p ON p.id=cm.product_id
                WHERE cm.registered_client_id=? AND cm.client_type='WEB'
                  AND (cm.product_id IS NULL OR p.status='ACTIVE')
                """, (row, i) -> new Object[]{row.getObject(1, UUID.class), row.getString(2)}, registered.getId());
        if (products.size() != 1) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        Object[] product = products.getFirst();
        Set<String> scopes = Set.copyOf(List.of(scope.trim().split(" +")));
        Entry entry;
        if (product[0] == null && "iam-admin-web".equals(clientId)) {
            if (scopes.equals(Set.of("openid", "platform"))) entry = Entry.PLATFORM;
            else if (scopes.equals(Set.of("openid", "tenant"))) entry = Entry.TENANT;
            else throw new BusinessException(ErrorCode.INVALID_REQUEST);
        } else {
            if (product[0] == null || !scopes.equals(Set.of("openid"))) throw new BusinessException(ErrorCode.INVALID_REQUEST);
            entry = Entry.BUSINESS;
        }
        if (!registered.getScopes().containsAll(scopes)) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        return new Client(registered, (UUID) product[0], product[1] == null ? "IAM_ADMIN" : (String) product[1], entry, scopes);
    }

    UUID invitedTenant(UUID account, UUID product, UUID invitation) {
        return jdbc.queryForList("""
                SELECT m.tenant_id FROM iam_account_tenant m JOIN iam_tenant_invitation i
                    ON i.invitation_id=m.join_invitation_id AND i.tenant_id=m.tenant_id
                    AND i.accepted_account_id=m.account_id
                WHERE m.account_id=? AND i.target_product_id=? AND i.invitation_id=?
                  AND i.status='ACCEPTED' AND m.status='ACTIVE' AND m.removed_at IS NULL
                """, UUID.class, account, product, invitation).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.ACCESS_DENIED));
    }

    Selection select(UUID account, long version, Client client, UUID selected) {
        var accounts = jdbc.query("""
                SELECT account_type,platform_role FROM iam_account
                WHERE account_id=? AND status='ACTIVE' AND account_token_version=?
                """, (row, i) -> new String[]{row.getString(1), row.getString(2)}, account, version);
        if (accounts.size() != 1) throw new BusinessException(ErrorCode.SESSION_REVOKED);
        requireUnguarded(List.of("iam:account:ver:" + account));
        String[] identity = accounts.getFirst();
        if (!client.entry().accountType.equals(identity[0])) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        if (client.entry() == Entry.PLATFORM) {
            if (identity[1] == null) throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
            return new Selection(null, false, List.of());
        }
        var choices = choices(account, client.entry(), client.product());
        if (choices.isEmpty()) throw new BusinessException(ErrorCode.NO_AVAILABLE_TENANT);
        if (selected != null) {
            if (choices.stream().noneMatch(c -> c.tenant_id().equals(selected))) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            requireTenant(account, client, selected);
            return new Selection(selected, false, choices);
        }
        if (client.entry() == Entry.TENANT) {
            UUID tenant = choices.getFirst().tenant_id();
            requireTenant(account, client, tenant);
            return new Selection(tenant, false, choices);
        }
        var recent = jdbc.queryForList("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=? AND product_id=?",
                UUID.class, account, client.product());
        UUID previous = recent.isEmpty() ? null : recent.getFirst();
        boolean valid = previous != null && choices.stream().anyMatch(c -> c.tenant_id().equals(previous));
        UUID tenant = valid ? previous : choices.getFirst().tenant_id();
        requireTenant(account, client, tenant);
        return new Selection(tenant, previous != null && !valid, choices);
    }

    List<Choice> choices(UUID account, Entry entry, UUID product) {
        if (entry == Entry.PLATFORM) return List.of();
        boolean management = entry == Entry.TENANT;
        Timestamp now = Timestamp.from(clock.instant());
        return jdbc.query("""
                SELECT t.tenant_id,t.tenant_name
                FROM iam_account_tenant m JOIN iam_tenant t USING(tenant_id)
                LEFT JOIN iam_tenant_subscription s ON s.tenant_id=t.tenant_id AND s.product_id=?
                WHERE m.account_id=? AND m.status='ACTIVE' AND m.removed_at IS NULL AND t.status='ACTIVE'
                  AND ((? AND m.iam_role='TENANT_ADMIN' AND NOT EXISTS (
                          SELECT FROM iam_account_tenant other
                          WHERE other.account_id=m.account_id AND other.tenant_id<>m.tenant_id))
                       OR (NOT ? AND s.status='ACTIVE'
                       AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)))
                ORDER BY m.joined_at,t.tenant_id
                """, (row, i) -> new Choice(row.getObject(1, UUID.class), row.getString(2)),
                product, account, management, management,
                now, now);
    }

    void requireAvailable(UUID account, List<UUID> tenants, String audience) {
        var keys = new java.util.ArrayList<String>();
        for (UUID tenant : tenants) {
            keys.add("iam:tenant:" + tenant);
            keys.add("iam:membership:" + account + ":" + tenant);
            if (!"IAM_ADMIN".equals(audience)) keys.add("iam:entitlement:" + tenant + ":" + audience);
        }
        if (!keys.isEmpty()) requireUnguarded(keys);
    }

    private void requireTenant(UUID account, Client client, UUID tenant) {
        requireAvailable(account, List.of(tenant), client.audience());
    }

    void requireUnguarded(List<String> keys) {
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=ANY(?))",
                Boolean.class, new org.springframework.jdbc.support.SqlArrayValue("text", keys.toArray())))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
