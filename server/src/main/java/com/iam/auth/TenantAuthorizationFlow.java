package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.RefreshTokenStore.Membership;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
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
    record Choice(UUID tenant_id, String tenant_name, @JsonIgnore Membership membership) {}
    record Selection(UUID tenant, Membership membership, boolean fallback, List<Choice> choices) {}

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
        requireCodeClient(registered);
        var products = jdbc.query("""
                SELECT cm.product_id,p.product_code FROM iam_client_metadata cm
                LEFT JOIN iam_product p ON p.id=cm.product_id
                WHERE cm.registered_client_id=? AND cm.client_type='WEB'
                  AND (cm.product_id IS NULL OR p.status='ACTIVE')
                """, (row, i) -> new Product(row.getObject(1, UUID.class), row.getString(2)), registered.getId());
        if (products.size() != 1) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return scopedClient(registered, products.getFirst(), scope);
    }

    private record Product(UUID id, String code) {}

    private static void requireCodeClient(RegisteredClient registered) {
        if (registered == null || !registered.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC))
                || !registered.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || !registered.getClientSettings().isRequireProofKey()) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
    }

    private static Client scopedClient(RegisteredClient registered, Product product, String scope) {
        Set<String> scopes = Set.copyOf(List.of(scope.trim().split(" +")));
        Entry entry;
        if (product.id() == null && "iam-admin-web".equals(registered.getClientId())) {
            if (scopes.equals(Set.of("openid", "platform"))) entry = Entry.PLATFORM;
            else if (scopes.equals(Set.of("openid", "tenant"))) entry = Entry.TENANT;
            else throw new BusinessException(ErrorCode.INVALID_REQUEST);
        } else {
            if (product.id() == null || !scopes.equals(Set.of("openid"))) throw new BusinessException(ErrorCode.INVALID_REQUEST);
            entry = Entry.BUSINESS;
        }
        if (!registered.getScopes().containsAll(scopes)) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        return new Client(registered, product.id(), product.code() == null ? "IAM_ADMIN" : product.code(), entry, scopes);
    }

    Map<String, Client> invitationClients(Set<String> clientIds) {
        if (clientIds.isEmpty()) return Map.of();
        var clients = new HashMap<String, Client>();
        var mapper = new JdbcRegisteredClientRepository.RegisteredClientRowMapper();
        jdbc.query("""
                SELECT c.*,cm.product_id,p.product_code
                FROM oauth2_registered_client c JOIN iam_client_metadata cm ON cm.registered_client_id=c.id
                JOIN iam_product p ON p.id=cm.product_id
                WHERE c.client_id=ANY(?) AND cm.client_type='WEB' AND p.status='ACTIVE'
                """, row -> {
            try {
                var registered = mapper.mapRow(row, row.getRow() - 1);
                requireCodeClient(registered);
                var product = new Product(row.getObject("product_id", UUID.class), row.getString("product_code"));
                clients.put(registered.getClientId(), scopedClient(registered, product, "openid"));
            } catch (BusinessException | IllegalArgumentException | IllegalStateException
                     | ClassCastException | NullPointerException invalid) {
                // 单个登记无法解析或不满足授权码要求时，其余产品仍可接续。
            }
        }, new SqlArrayValue("text", clientIds.toArray()));
        return clients;
    }

    // 接续只核实本次入企关系及对应邀请的目标，不读取其他可选企业或最近偏好。
    Set<UUID> joinedProducts(UUID account, long version, UUID invitation, UUID tenant, UUID membership) {
        var now = Timestamp.from(clock.instant());
        return Set.copyOf(jdbc.queryForList("""
                SELECT target.product_id
                FROM iam_account a JOIN iam_account_tenant m ON m.account_id=a.account_id
                JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                    AND i.tenant_id=m.tenant_id AND i.accepted_account_id=m.account_id
                JOIN iam_invitation_product target ON target.invitation_id=i.invitation_id
                JOIN iam_tenant t ON t.tenant_id=m.tenant_id
                JOIN iam_product p ON p.id=target.product_id
                JOIN iam_tenant_subscription s ON s.tenant_id=t.tenant_id AND s.product_id=p.id
                WHERE a.account_id=? AND a.account_token_version=? AND a.status='ACTIVE' AND a.account_type='PERSONAL'
                  AND i.invitation_id=? AND i.status='ACCEPTED'
                  AND m.tenant_id=? AND m.id=? AND m.status='ACTIVE' AND m.removed_at IS NULL
                  AND t.status='ACTIVE' AND p.status='ACTIVE' AND s.status='ACTIVE'
                  AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)
                  AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (?,?,?,? || p.product_code))
                """, UUID.class, account, version, invitation, tenant, membership,
                now, now, "iam:account:ver:" + account, AuthStateKey.membership(account, tenant, membership).value(),
                "iam:tenant:" + tenant, "iam:entitlement:" + tenant + ":"));
    }

    UUID invitedTenant(UUID account, UUID product, UUID invitation) {
        return invitedMembership(account, product, invitation).tenant();
    }

    record InviteTarget(UUID tenant, UUID membership) {}

    void requireInvitedMembership(UUID account, UUID product, UUID invitation, UUID tenant, UUID membership) {
        if (!invitedMembership(account, product, invitation).equals(new InviteTarget(tenant, membership))) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
    }

    private InviteTarget invitedMembership(UUID account, UUID product, UUID invitation) {
        return jdbc.query("""
                SELECT m.tenant_id,m.id FROM iam_account_tenant m JOIN iam_tenant_invitation i
                    ON i.invitation_id=m.join_invitation_id AND i.tenant_id=m.tenant_id
                    AND i.accepted_account_id=m.account_id
                JOIN iam_invitation_product target ON target.invitation_id=i.invitation_id
                WHERE m.account_id=? AND target.product_id=? AND i.invitation_id=?
                  AND i.status='ACCEPTED' AND m.status='ACTIVE' AND m.removed_at IS NULL
                """, (row, i) -> new InviteTarget(row.getObject(1, UUID.class), row.getObject(2, UUID.class)),
                account, product, invitation).stream().findFirst()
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
            return new Selection(null, null, false, List.of());
        }
        var candidates = choices(account, client.entry(), client.product());
        if (candidates.isEmpty()) throw new BusinessException(ErrorCode.NO_AVAILABLE_TENANT);
        Choice chosen = candidates.getFirst();
        boolean fallback = false;
        if (selected != null) {
            chosen = candidates.stream().filter(c -> c.tenant_id().equals(selected)).findFirst()
                    .orElseThrow(() -> new BusinessException(ErrorCode.ACCESS_DENIED));
        } else if (client.entry() == Entry.BUSINESS) {
            var recent = jdbc.queryForList("""
                    SELECT m.id FROM iam_recent_tenant r LEFT JOIN iam_account_tenant m
                      ON m.id=r.membership_id AND m.tenant_id=r.tenant_id AND m.account_id=r.account_id
                    WHERE r.account_id=? AND r.product_id=?
                    """, UUID.class, account, client.product());
            if (!recent.isEmpty()) {
                var previous = candidates.stream().filter(c -> c.membership().id().equals(recent.getFirst())).findFirst();
                chosen = previous.orElse(chosen);
                fallback = previous.isEmpty();
            }
        }
        UUID tenant = chosen.tenant_id();
        requireAvailable(account, List.of(chosen), client.audience());
        return new Selection(tenant, chosen.membership(), fallback, candidates);
    }

    List<Choice> choices(UUID account, Entry entry, UUID product) {
        if (entry == Entry.PLATFORM) return List.of();
        boolean management = entry == Entry.TENANT;
        Timestamp now = Timestamp.from(clock.instant());
        return jdbc.query("""
                SELECT t.tenant_id,t.tenant_name,m.id,m.membership_version
                FROM iam_account_tenant m JOIN iam_tenant t USING(tenant_id)
                LEFT JOIN iam_tenant_subscription s ON s.tenant_id=t.tenant_id AND s.product_id=?
                WHERE m.account_id=? AND m.status='ACTIVE' AND m.removed_at IS NULL AND t.status='ACTIVE'
                  AND ((? AND m.iam_role='TENANT_ADMIN' AND NOT EXISTS (
                          SELECT FROM iam_account_tenant other
                          WHERE other.account_id=m.account_id AND other.tenant_id<>m.tenant_id))
                       OR (NOT ? AND s.status='ACTIVE'
                       AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?)))
                ORDER BY m.joined_at,t.tenant_id
                """, (row, i) -> new Choice(row.getObject(1, UUID.class), row.getString(2),
                        new Membership(row.getObject(3, UUID.class), row.getLong(4))),
                product, account, management, management,
                now, now);
    }

    void requireAvailable(UUID account, List<Choice> choices, String audience) {
        var keys = new java.util.ArrayList<String>();
        for (Choice choice : choices) {
            UUID tenant = choice.tenant_id();
            keys.add("iam:tenant:" + tenant);
            keys.add(AuthStateKey.membership(account, tenant, choice.membership().id()).value());
            if (!"IAM_ADMIN".equals(audience)) keys.add("iam:entitlement:" + tenant + ":" + audience);
        }
        if (!keys.isEmpty()) requireUnguarded(keys);
    }

    void requireUnguarded(List<String> keys) {
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=ANY(?))",
                Boolean.class, new org.springframework.jdbc.support.SqlArrayValue("text", keys.toArray())))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
