package com.iam.support;

import java.util.UUID;

import com.iam.identity.AccountAccessService.Operator;
import org.springframework.jdbc.core.JdbcTemplate;

public final class PlatformSessions {
    private PlatformSessions() {}

    public static Operator bootstrap(JdbcTemplate jdbc) {
        UUID id = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE account_type='PLATFORM' AND platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        return open(jdbc, id);
    }

    public static Operator open(JdbcTemplate jdbc, UUID id) {
        return jdbc.queryForObject("""
                INSERT INTO iam_refresh_session(session_id,account_id,client_id,client_type,audience,
                    account_token_version,idle_expires_at,absolute_expires_at)
                SELECT gen_random_uuid(),account_id,'iam-admin-web','WEB','IAM_ADMIN',
                    account_token_version,now()+interval '1 hour',now()+interval '2 hours'
                FROM iam_account WHERE account_id=?
                RETURNING account_id,session_id,account_token_version
                """, (row, index) -> new Operator(row.getObject("account_id", UUID.class),
                row.getObject("session_id", UUID.class), row.getLong("account_token_version")), id);
    }
}
