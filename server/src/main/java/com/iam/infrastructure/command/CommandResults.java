package com.iam.infrastructure.command;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;
import java.util.function.Supplier;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.iam.common.v2.CommandConflict;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
public class CommandResults {
    public record Receipt(@JsonProperty("resource_id") UUID resourceId, long revision) {}
    public record Outcome(Receipt receipt, boolean replay) {}

    private final JdbcTemplate jdbc;

    public CommandResults(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // 调用方先复核当前权限，再在同一个 READ COMMITTED 事务中完成业务、回执和成功审计。
    @Transactional(propagation = Propagation.MANDATORY)
    public Outcome execute(String principal, String operation, UUID key, byte[] canonicalRequest,
                           Supplier<Receipt> create) {
        String digest = digest(canonicalRequest);
        String lock = "iam:command:" + principal + ":" + operation + ":" + key;
        jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", row -> {}, lock);
        Receipt existing = jdbc.query("""
                SELECT body_digest, resource_id, revision FROM iam_command_result
                WHERE principal=? AND operation=? AND request_key=?
                  AND created_at > statement_timestamp() - interval '24 hours'
                FOR UPDATE
                """, rs -> {
            if (!rs.next()) return null;
            if (!digest.equals(rs.getString(1))) throw new CommandConflict(CommandConflict.Code.REQUEST_CONFLICT);
            return new Receipt(rs.getObject(2, UUID.class), rs.getLong(3));
        }, principal, operation, key);
        if (existing != null) return new Outcome(existing, true);

        Receipt receipt = create.get();
        jdbc.update("""
                INSERT INTO iam_command_result(principal, operation, request_key, body_digest, resource_id,
                                               revision, created_at)
                VALUES (?, ?, ?, ?, ?, ?, clock_timestamp())
                ON CONFLICT (principal, operation, request_key) DO UPDATE
                SET body_digest=excluded.body_digest, resource_id=excluded.resource_id,
                    revision=excluded.revision, created_at=excluded.created_at
                """, principal, operation, key, digest, receipt.resourceId(), receipt.revision());
        return new Outcome(receipt, false);
    }

    private static String digest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }

    @Scheduled(initialDelayString = "PT1H", fixedDelayString = "PT1H")
    public void expire() {
        jdbc.update("""
                DELETE FROM iam_command_result WHERE ctid IN (
                    SELECT ctid FROM iam_command_result WHERE created_at <= statement_timestamp() - interval '24 hours'
                    ORDER BY created_at LIMIT 1000 FOR UPDATE SKIP LOCKED)
                """);
    }
}
