package com.iam.infrastructure;

import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
@TestPropertySource(properties = "spring.flyway.target=2")
class SupportMigrationIT extends ContainerIntegrationTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void sameOperationCanGuardMultipleKeysButEachKeyHasOneOwner() {
        UUID operation = UUID.randomUUID();
        String insert = "INSERT INTO iam_auth_state_guard (state_key, operation_id) VALUES (?, ?)";
        jdbc.update(insert, "account", operation);
        jdbc.update(insert, "session", operation);
        assertThatThrownBy(() -> jdbc.update(insert, "account", UUID.randomUUID()))
                .isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void retryRemainsPossibleAfterGuardRelease() {
        UUID operation = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_auth_state_guard (state_key, operation_id) VALUES ('account', ?)", operation);
        jdbc.update("INSERT INTO iam_auth_state_outbox (state_key, guard_id) VALUES ('account', ?)", operation);
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE operation_id = ?", operation);
        assertThat(jdbc.update("""
                UPDATE iam_auth_state_outbox SET retry_count = retry_count + 1,
                    next_retry_at = now() + interval '1 minute', last_error = 'timeout'
                WHERE state_key = 'account' AND guard_id = ? AND retry_count = 0 AND next_retry_at <= now()
                """, operation)).isOne();
        assertThatThrownBy(() -> jdbc.update("INSERT INTO iam_auth_state_outbox (state_key) VALUES ('account')"))
                .isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void unguardedRetryCannotHaveNegativeCount() {
        jdbc.update("INSERT INTO iam_auth_state_outbox (state_key) VALUES ('session')");
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_auth_state_outbox SET retry_count = -1 WHERE state_key = 'session'"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void auditCanReferenceBusinessRowsThatNeverCommitted() {
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_audit_log (request_id, actor_id, tenant_id, action, target, result, ip, summary)
                VALUES ('req', ?, ?, 'CREATE', 'tenant', 'FAILURE', '::1', 'conflict') RETURNING id
                """, UUID.class, UUID.randomUUID(), UUID.randomUUID());
        assertThat(id).isNotNull();
    }

    private void insertSigningKey(String kid, String publicJwk) {
        jdbc.update("""
                INSERT INTO iam_jwk_key (kid, status, public_jwk, private_key_ciphertext, kek_ref, activated_at)
                VALUES (?, 'ACTIVE', ?::jsonb, ?, 'test-kek', now())
                """, kid, publicJwk, new byte[] {1, 2, 3});
    }

    private void activate(String kid) {
        insertSigningKey(kid, """
                {"kid":"%s","kty":"RSA","n":"AQAB_w","e":"AQAB"}
                """.formatted(kid));
    }

    @Test
    void onlyOneKeyCanSign() {
        activate("first");
        assertThatThrownBy(() -> activate("second")).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void rotationAllowsVerificationUntilRetirement() {
        activate("first");
        jdbc.update("UPDATE iam_jwk_key SET status = 'VERIFY_ONLY', verify_until = now() WHERE kid = 'first'");
        activate("second");
        assertThat(jdbc.update("""
                UPDATE iam_jwk_key SET status = 'RETIRED', retired_at = now() WHERE kid = 'first'
                """)).isOne();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "status = 'VERIFY_ONLY'",
            "status = 'RETIRED', verify_until = now()",
            "status = 'RETIRED', verify_until = now() + interval '1 hour', retired_at = now()",
            "status = 'UNKNOWN', verify_until = now()",
            "retired_at = now()"
    })
    void rejectsInvalidRotation(String assignment) {
        activate("first");
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_jwk_key SET " + assignment + " WHERE kid = 'first'"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            """
            {"kid":"other","kty":"RSA","n":"AQAB_w","e":"AQAB"}
            """,
            """
            {"kid":"first","kty":"RSA","n":"AQAB_w"}
            """,
            """
            {"kid":"first","kty":"RSA","n":"AQAB/w==","e":"AQAB"}
            """,
            """
            {"kid":"first","kty":"RSA","n":"AQAB_w","e":"AQAB","d":"private"}
            """
    })
    void rejectsInvalidOrPrivateJwk(String jwk) {
        assertThatThrownBy(() -> insertSigningKey("first", jwk))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private UUID createSession() {
        UUID account = jdbc.queryForObject("""
                INSERT INTO iam_account (phone, password_hash, display_name, account_type)
                VALUES ('13800000000', 'test-hash', 'Alice', 'PERSONAL') RETURNING account_id
                """, UUID.class);
        jdbc.update("""
                INSERT INTO iam_sso_session (session_hash, account_id, account_token_version,
                    idle_expires_at, absolute_expires_at)
                SELECT repeat('a', 64), account_id, account_token_version,
                    now() + interval '8 hours', now() + interval '24 hours'
                FROM iam_account WHERE account_id = ?
                """, account);
        return account;
    }

    @Test
    void revokedSessionKeepsLoginVersion() {
        UUID account = createSession();
        jdbc.update("UPDATE iam_account SET account_token_version = 2 WHERE account_id = ?", account);
        assertThat(jdbc.update("""
                UPDATE iam_sso_session SET revoked_at = now()
                WHERE account_id = ? AND account_token_version = 1 AND revoked_at IS NULL
                """, account)).isOne();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "session_hash = repeat('A', 64)",
            "session_hash = repeat('a', 63)",
            "account_id = gen_random_uuid()",
            "account_token_version = 0",
            "last_seen_at = created_at - interval '1 second'",
            "last_seen_at = idle_expires_at",
            "absolute_expires_at = idle_expires_at - interval '1 second'"
    })
    void rejectsInvalidSession(String assignment) {
        UUID account = createSession();
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_sso_session SET " + assignment + " WHERE account_id = ?", account))
                .isInstanceOf(DataIntegrityViolationException.class);
    }
}
