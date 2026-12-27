package com.iam.support;

import java.util.UUID;

import com.iam.token.RefreshTokenStore.Membership;
import org.springframework.jdbc.core.JdbcTemplate;

public final class Memberships {
    private Memberships() {}

    public static String stateKey(JdbcTemplate jdbc, UUID account, UUID tenant) {
        UUID id = jdbc.queryForObject("""
                SELECT id FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                ORDER BY removed_at DESC NULLS FIRST, joined_at DESC, id DESC LIMIT 1
                """, UUID.class, account, tenant);
        return "iam:membership:" + account + ":" + tenant + ":" + id;
    }

    public static Membership current(JdbcTemplate jdbc, UUID account, UUID tenant) {
        if (tenant == null) return null;
        return jdbc.queryForObject("""
                SELECT id,membership_version FROM iam_account_tenant
                WHERE account_id=? AND tenant_id=? AND status<>'REMOVED'
                """, (row, i) -> new Membership(row.getObject(1, UUID.class), row.getLong(2)), account, tenant);
    }
}
