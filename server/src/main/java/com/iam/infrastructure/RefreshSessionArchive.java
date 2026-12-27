package com.iam.infrastructure;

import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class RefreshSessionArchive {
    private final JdbcTemplate jdbc;

    public RefreshSessionArchive(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // idle_expires_at <= absolute_expires_at，使用 refresh_expiry 索引即可覆盖两种过期。
    // 多实例跳过正在刷新或归档的行，待补偿的会话仍保留权威快照。
    @Scheduled(cron = "${iam.refresh-session.archive-cron:0 * * * * *}")
    @Transactional
    public void archiveExpired() {
        var candidates = jdbc.queryForList("""
                SELECT session_id FROM iam_refresh_session s
                WHERE idle_expires_at <= now()
                  AND NOT EXISTS (
                      SELECT 1 FROM iam_auth_state_outbox
                      WHERE state_key = 'iam:session:state:' || s.session_id::text
                  )
                ORDER BY idle_expires_at
                LIMIT 500 FOR UPDATE OF s SKIP LOCKED
                """, UUID.class);
        if (candidates.isEmpty()) {
            return;
        }

        // 取得行锁前，撤销事务可能已提交并释放锁，首条语句的快照仍看不到新 Outbox。
        // READ COMMITTED 下另起一条语句复查，两次删除共用锁定后确认的名单。
        var ids = jdbc.queryForList("""
                SELECT s.session_id FROM unnest(?::uuid[]) AS s(session_id)
                WHERE NOT EXISTS (
                    SELECT 1 FROM iam_auth_state_outbox
                    WHERE state_key = 'iam:session:state:' || s.session_id::text
                )
                """, UUID.class, new SqlArrayValue("uuid", candidates.toArray()));
        if (ids.isEmpty()) {
            return;
        }

        // 只随所属会话清理整个 RT 家族，活跃会话仍需要已消费的历史哈希检测重放。
        jdbc.update("DELETE FROM iam_refresh_token WHERE session_id = ANY (?)",
                new SqlArrayValue("uuid", ids.toArray()));
        jdbc.update("""
                WITH expired AS (
                    DELETE FROM iam_refresh_session WHERE session_id = ANY (?)
                    RETURNING session_id, account_id, tenant_id, membership_id, client_id, status,
                              created_at, idle_expires_at, absolute_expires_at, revoked_at
                )
                INSERT INTO iam_refresh_session_archive
                    (session_id, account_id, tenant_id, membership_id, client_id, status,
                     created_at, idle_expires_at, absolute_expires_at, revoked_at)
                SELECT * FROM expired
                """, new SqlArrayValue("uuid", ids.toArray()));
    }
}
