package com.iam.tenant;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

@Component
public final class WechatRecipients {
    private final MemberReadAccess access;
    private final JdbcTemplate jdbc;
    private final Clock clock;

    WechatRecipients(MemberReadAccess access, JdbcTemplate jdbc, Clock clock) {
        this.access = access;
        this.jdbc = jdbc;
        this.clock = clock;
    }

    sealed interface Item permits Consent, Delivery, Unavailable {}
    record Consent(UUID membership_id, String status, UUID binding_id) implements Item {}
    record Delivery(UUID membership_id, String status, UUID binding_id, String openid) implements Item {
        @Override public String toString() { return "Delivery[REDACTED]"; }
    }
    record Unavailable(UUID membership_id, String status) implements Item {}
    public record Result(String app_id, List<Item> items) {
        @Override public String toString() { return "Result[REDACTED]"; }
    }

    public Result resolve(WechatServiceAccess.Scope caller, String client, Set<UUID> ids, String reference,
                          Supplier<String> currentApp) {
        var scope = new MemberReadAccess.Scope(caller.tenant(), caller.product());
        return access.readEligibility(scope, () -> {
            String app = currentApp.get();
            var remaining = new HashSet<>(ids);
            var items = new ArrayList<Item>(ids.size());
            // 非本企业或非个人永远不关联账号。受保护的已知关系使整批失败。
            jdbc.query("""
                    WITH people AS (
                        SELECT m.id,m.tenant_id,m.account_id,m.status='ACTIVE' AND m.removed_at IS NULL
                               AND a.status='ACTIVE' AS active
                        FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                        WHERE m.tenant_id=? AND a.account_type='PERSONAL'
                    )
                    SELECT r.id,m.account_id,w.id AS binding_id,
                           CASE WHEN ? THEN w.openid END AS openid,
                           EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                              'iam:account:ver:' || m.account_id,
                              'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id)) AS guarded
                    FROM unnest(?::uuid[]) r(id)
                    LEFT JOIN people m ON m.id=r.id
                    LEFT JOIN iam_external_identity w ON m.active AND w.account_id=m.account_id
                        AND w.provider='WECHAT_MINI' AND w.app_id=?
                    """, row -> {
                var id = row.getObject("id", UUID.class);
                if (!remaining.remove(id) || row.getBoolean("guarded")) throw unavailable();
                var binding = row.getObject("binding_id", UUID.class);
                if (binding == null) {
                    items.add(new Unavailable(id, "UNAVAILABLE"));
                } else if (reference == null) {
                    String openid = row.getString("openid");
                    if (openid == null || openid.isBlank()) throw unavailable();
                    items.add(new Delivery(id, "AVAILABLE", binding, openid));
                } else if (matches(scope, id, row.getObject("account_id", UUID.class), client, binding, reference)) {
                    items.add(new Consent(id, "AVAILABLE", binding));
                } else {
                    items.add(new Unavailable(id, "UNAVAILABLE"));
                }
            }, scope.tenant(), reference == null, new SqlArrayValue("uuid", ids.toArray()), app);
            if (!remaining.isEmpty()) throw unavailable();
            return new Result(app, items);
        });
    }

    // 仅单人意愿模式执行。先按任职、会话归属和四版本收窄，再计算 sid 摘要。
    static final String SESSION = """
            WITH candidates AS MATERIALIZED (
                SELECT s.session_id FROM iam_refresh_session s
                JOIN iam_account a ON a.account_id=s.account_id AND a.account_token_version=s.account_token_version
                JOIN iam_tenant t ON t.tenant_id=s.tenant_id AND t.tenant_version=s.tenant_version
                JOIN iam_account_tenant m ON m.id=s.membership_id AND m.membership_version=s.membership_version
                JOIN iam_product p ON p.product_code=s.audience
                JOIN iam_tenant_subscription e ON e.product_id=p.id AND e.tenant_id=s.tenant_id
                    AND e.entitlement_version=s.entitlement_version
                WHERE s.membership_id=? AND s.tenant_id=? AND s.account_id=? AND s.client_id=?
                    AND s.client_type='WECHAT_MINI' AND s.audience=? AND s.status='ACTIVE'
                    AND s.wechat_binding_id=? AND s.idle_expires_at>? AND s.absolute_expires_at>?
            )
            SELECT EXISTS (SELECT FROM candidates WHERE encode(sha256(convert_to(session_id::text,'UTF8')),'hex')=?)
            """;

    private boolean matches(MemberReadAccess.Scope scope, UUID membership, UUID account, String client, UUID binding,
                            String reference) {
        var now = OffsetDateTime.now(clock);
        return Boolean.TRUE.equals(jdbc.queryForObject(SESSION, Boolean.class, membership, scope.tenant(), account,
                client, scope.product(), binding, now, now, reference));
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
