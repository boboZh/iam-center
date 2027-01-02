package com.iam.infrastructure;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.util.Assert;

/** 受 guard 保护的状态。会话撤销不写 BLOCKED。 */
public record AuthStateKey(String value) {
    private static final String ID = "[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}";

    public AuthStateKey {
        Assert.isTrue(value != null && (value.matches("iam:account:ver:" + ID)
                || value.matches("iam:tenant:" + ID)
                || value.matches("iam:org:authz:" + ID)
                || value.matches("iam:authz:" + ID + ":" + ID + ":" + ID)
                || value.matches("iam:membership:" + ID + ":" + ID + ":" + ID)
                || value.matches("iam:entitlement:" + ID + ":[A-Z][A-Z0-9_]{0,31}")
                    && !value.endsWith(":IAM_ADMIN")), "Invalid guarded state key");
    }

    public static AuthStateKey org(UUID tenant) { return new AuthStateKey("iam:org:authz:" + tenant); }

    public static AuthStateKey authorization(UUID tenant, UUID member, UUID product) {
        return new AuthStateKey("iam:authz:" + tenant + ":" + member + ":" + product);
    }

    public static AuthStateKey membership(UUID account, UUID tenant, UUID membership) {
        return new AuthStateKey("iam:membership:" + account + ":" + tenant + ":" + membership);
    }

    public String readSnapshot(JdbcTemplate jdbc) {
        String snapshot = readSnapshots(jdbc, List.of(this)).get(value);
        if (snapshot == null) {
            throw new EmptyResultDataAccessException(1);
        }
        return snapshot;
    }

    /** 回填时用同一条语句核对 guard 和业务状态，缺行或处于保护期均不回填。 */
    public Optional<String> readUnguardedSnapshot(JdbcTemplate jdbc) {
        String sql = """
                SELECT s.snapshot
                FROM (%s) AS s(name, snapshot)
                WHERE NOT EXISTS (SELECT 1 FROM iam_auth_state_guard WHERE state_key = s.name)
                """.formatted(snapshotSql(value.split(":", 3)[1]));
        return jdbc.queryForList(sql, String.class, new SqlArrayValue("text", value))
                .stream().findFirst();
    }

    /** 每种键一次集合查询。缺行的键不发布，保留 guard 和 Outbox。 */
    public static Map<String, String> readSnapshots(JdbcTemplate jdbc, List<AuthStateKey> keys) {
        var byType = keys.stream().map(AuthStateKey::value)
                .collect(Collectors.groupingBy(key -> key.split(":", 3)[1]));
        Map<String, String> snapshots = new HashMap<>();
        byType.forEach((type, names) -> jdbc.query(snapshotSql(type), row -> {
            snapshots.put(row.getString(1), row.getString(2));
        }, new SqlArrayValue("text", names.toArray())));
        return snapshots;
    }

    private static String snapshotSql(String type) {
        return switch (type) {
            case "account" -> """
                    SELECT k.name, json_build_object('status', status, 'version', account_token_version)::text
                    FROM unnest(?::text[]) AS k(name)
                    JOIN iam_account ON account_id = split_part(k.name, ':', 4)::uuid
                    """;
            case "org" -> """
                    SELECT k.name,org_authz_version::text FROM unnest(?::text[]) AS k(name)
                    JOIN iam_org_state ON tenant_id=split_part(k.name,':',4)::uuid
                    """;
            case "authz" -> """
                    SELECT k.name,authz_version::text FROM unnest(?::text[]) AS k(name)
                    JOIN iam_authz_state ON tenant_id=split_part(k.name,':',3)::uuid
                        AND membership_id=split_part(k.name,':',4)::uuid AND product_id=split_part(k.name,':',5)::uuid
                    """;
            case "tenant" -> """
                    SELECT k.name, json_build_object('status', status, 'version', tenant_version)::text
                    FROM unnest(?::text[]) AS k(name)
                    JOIN iam_tenant ON tenant_id = split_part(k.name, ':', 3)::uuid
                    """;
            case "membership" -> """
                    SELECT k.name, json_build_object('status', status, 'version', membership_version, 'membershipId', id)::text
                    FROM unnest(?::text[]) AS k(name)
                    JOIN iam_account_tenant ON account_id = split_part(k.name, ':', 3)::uuid
                        AND tenant_id = split_part(k.name, ':', 4)::uuid
                        AND id = split_part(k.name, ':', 5)::uuid
                    """;
            // 读方按 [startsAt, expiresAt) 判定生效时间，跨越边界无需重新发布。
            case "entitlement" -> """
                    SELECT k.name, json_build_object(
                        'status', CASE WHEN p.status = 'DISABLED' THEN 'DISABLED' ELSE s.status END,
                        'version', s.entitlement_version,
                        'startsAt', floor(extract(epoch FROM s.starts_at))::bigint,
                        'expiresAt', floor(extract(epoch FROM s.expires_at))::bigint)::text
                    FROM unnest(?::text[]) AS k(name)
                    JOIN iam_product p ON p.product_code = split_part(k.name, ':', 4)
                    JOIN iam_tenant_subscription s ON s.product_id = p.id
                        AND s.tenant_id = split_part(k.name, ':', 3)::uuid
                    """;
            default -> throw new IllegalStateException("Unsupported guarded state");
        };
    }
}
