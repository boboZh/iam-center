package com.iam.infrastructure;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import com.iam.support.ContainerIntegrationTest;
import com.iam.token.AuthStateService;
import com.iam.token.OutboxOperations;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = "iam.refresh-session.archive-cron=-")
class SessionStateIT extends ContainerIntegrationTest {
    @Autowired AuthStateService service;
    @Autowired OutboxOperations outbox;
    @Autowired AuthStateCache cache;
    @Autowired RefreshSessionArchive archive;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;

    @Test
    void delayedActiveCannotReappearAfterRevocationKeyIsLost() {
        UUID id = session(600, 7200);
        String key = "iam:session:state:" + id;
        assertThat(service.publishSession(id)).isTrue();
        assertThat(cache.publishSession(id, () -> {
            String active = redis.opsForValue().get(key);
            revoke(id);
            assertThat(service.publishSession(id)).isTrue();
            assertThat(redis.delete(key)).isTrue();
            return active;
        })).isFalse();
        assertThat(redis.hasKey(key)).isFalse();
    }

    @Test
    void activeUsesAbsoluteDeadlineAndCannotUndoRevocation() throws Exception {
        UUID id = session(600, 7200);
        String key = "iam:session:state:" + id;
        assertThat(redis.hasKey(key)).isFalse();
        assertThat(service.publishSession(id)).isTrue();
        String active = redis.opsForValue().get(key);
        JSONAssert.assertEquals(snapshot(id, "ACTIVE"), active, true);
        assertThat(redis.getExpire(key)).isBetween(10790L, 10800L);

        revoke(id);
        assertThat(service.publishSession(id)).isTrue();
        assertThat(redis.getExpire(key)).isBetween(3590L, 3600L);
        assertThat(cache.publishSession(id, () -> active)).isFalse();
        JSONAssert.assertEquals(snapshot(id, "REVOKED"), redis.opsForValue().get(key), true);
    }

    @Test
    void delayedPublicationCannotShortenRenewedSession() {
        UUID id = session(300, 7200);
        String key = "iam:session:state:" + id;
        service.publishSession(id);
        String original = redis.opsForValue().get(key);
        jdbc.update("""
                UPDATE iam_refresh_session SET idle_expires_at = idle_expires_at + interval '1 hour'
                WHERE session_id = ?
                """, id);
        assertThat(service.publishSession(id)).isTrue();
        String renewed = redis.opsForValue().get(key);
        assertThat(renewed).isNotEqualTo(original);
        assertThat(cache.publishSession(id, () -> original)).isFalse();
        assertThat(redis.opsForValue().get(key)).isEqualTo(renewed);
    }

    @Test
    void revokedUsesShorterRemainingLifetimeAndDeletesAtExpiry() {
        UUID id = session(300, 300);
        revoke(id);
        service.publishSession(id);
        assertThat(redis.getExpire("iam:session:state:" + id)).isBetween(290L, 300L);

        UUID expired = session(-60, -60);
        String key = "iam:session:state:" + expired;
        service.publishSession(expired);
        assertThat(redis.getExpire(key)).isBetween(3530L, 3540L);
        revoke(expired);
        service.publishSession(expired);
        assertThat(redis.hasKey(key)).isFalse();
    }

    @Test
    void onlyExpiredFamiliesWithoutPendingPublicationAreArchived() {
        UUID active = session(300, 7200);
        UUID expired = session(-300, 7200);
        UUID pending = session(-300, -60);
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", "iam:session:state:" + pending);
        for (UUID id : List.of(active, expired, pending)) {
            jdbc.update("""
                    INSERT INTO iam_refresh_token(token_hash, session_id, issued_at, expires_at, consumed_at)
                    VALUES (?, ?, now() - interval '2 days', now() - interval '1 day', now() - interval '36 hours')
                    """, id.toString().replace("-", "").repeat(2), id);
        }
        archive.archiveExpired();
        archive.archiveExpired();
        assertThat(jdbc.queryForList("SELECT session_id FROM iam_refresh_token", UUID.class))
                .containsExactlyInAnyOrder(active, pending);
        assertThat(jdbc.queryForList("SELECT session_id FROM iam_refresh_session", UUID.class))
                .contains(active, pending).doesNotContain(expired);
        assertThat(jdbc.queryForList("SELECT session_id FROM iam_refresh_session_archive", UUID.class))
                .contains(expired).doesNotContain(active, pending);
    }

    @Test
    void archiveRechecksOutboxCommittedBeforeRowLock(@Autowired TransactionTemplate transaction) {
        UUID first = session(-1800, 7200);
        UUID pending = session(-1200, 7200);
        String key = "iam:session:state:" + pending;
        // 游标让归档查询在取得快照、锁定首行后暂停，另一连接此时提交撤销和补偿。
        var paused = new JdbcTemplate(jdbc.getDataSource()) {
            @Override
            public <T> List<T> queryForList(String sql, Class<T> type) {
                execute("DECLARE candidates CURSOR FOR " + sql);
                var ids = new ArrayList<>(super.queryForList("FETCH 1 FROM candidates", type));
                assertThat(ids.getFirst()).isEqualTo(first);
                CompletableFuture.runAsync(() -> transaction.executeWithoutResult(status -> {
                    revoke(pending);
                    jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", key);
                })).join();
                ids.addAll(super.queryForList("FETCH ALL FROM candidates", type));
                execute("CLOSE candidates");
                return ids;
            }
        };
        transaction.executeWithoutResult(status -> new RefreshSessionArchive(paused).archiveExpired());
        assertThat(jdbc.queryForList("SELECT session_id FROM iam_refresh_session", UUID.class))
                .contains(pending).doesNotContain(first);
    }

    @Test
    void retryReadsLatestRevocationAndRestoresTtl() {
        UUID id = session(600, 7200);
        String key = "iam:session:state:" + id;
        assertThat(service.publishSession(id)).isTrue();
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key) VALUES (?)", key);
        revoke(id);
        outbox.retry(key);
        assertThat(redis.opsForValue().get(key)).contains("REVOKED");
        assertThat(redis.getExpire(key)).isBetween(1L, 3600L);
        assertThat(jdbc.queryForList("SELECT state_key FROM iam_auth_state_outbox", String.class)).doesNotContain(key);
    }

    private UUID session(int idle, int absolute) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id, account_id, client_id, client_type, audience,
                    account_token_version, created_at, idle_expires_at, absolute_expires_at)
                SELECT ?, account_id, 'iam-admin-web', 'WEB', 'IAM_ADMIN', account_token_version,
                    now() - interval '3 days', now() + make_interval(secs => ?), now() + make_interval(secs => ?)
                FROM iam_account LIMIT 1
                """, id, idle, absolute);
        return id;
    }

    private void revoke(UUID id) {
        jdbc.update("UPDATE iam_refresh_session SET status='REVOKED', revoked_at=now() WHERE session_id=?", id);
    }

    private String snapshot(UUID id, String status) {
        return jdbc.queryForObject("SELECT idle_expires_at, absolute_expires_at FROM iam_refresh_session WHERE session_id=?",
                (row, n) -> """
                        {"status":"%s","idleExpiresAt":%d,"absoluteExpiresAt":%d}
                        """.formatted(status, row.getTimestamp(1).toInstant().getEpochSecond(),
                        row.getTimestamp(2).toInstant().getEpochSecond()), id);
    }
}
