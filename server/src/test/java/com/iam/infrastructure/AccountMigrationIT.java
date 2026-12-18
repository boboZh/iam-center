package com.iam.infrastructure;

import java.util.UUID;

import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
class AccountMigrationIT extends ContainerIntegrationTest {

    @Autowired
    private JdbcTemplate jdbc;

    private void insert(String type, String username, String phone, String role) {
        jdbc.update("""
                INSERT INTO iam_account
                    (account_type, username, phone, platform_role, password_hash, display_name)
                VALUES (?, ?, ?, ?, 'test-hash', 'Test')
                """, type, username, phone, role);
    }

    @Test
    void personalAccountGetsDefaults() {
        insert("PERSONAL", null, "13800000000", null);
        var account = jdbc.queryForMap("SELECT * FROM iam_account WHERE phone = '13800000000'");
        assertThat(account.get("account_id")).isInstanceOf(UUID.class);
        assertThat(account).containsEntry("status", "ACTIVE")
                .containsEntry("must_change_password", false)
                .containsEntry("account_token_version", 1L);
        assertThat(account.get("created_at")).isNotNull();
        assertThat(account.get("updated_at")).isNotNull();
    }

    @Test
    void usernameIsUniqueAcrossAccountTypes() {
        insert("PLATFORM", "admin", null, "PLATFORM_ADMIN");
        assertThatThrownBy(() -> insert("TENANT_ADMIN", "admin", null, null))
                .isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void phoneIsUniqueEvenWithDifferentUsernames() {
        insert("PERSONAL", "alice", "13800000000", null);
        assertThatThrownBy(() -> insert("PERSONAL", "bob", "13800000000", null))
                .isInstanceOf(DuplicateKeyException.class);
    }

    @ParameterizedTest
    @CsvSource({
            "PERSONAL,,,",
            "PERSONAL,alice,,",
            "PERSONAL,,+8613800000000,",
            "PLATFORM,,13800000000,",
            "PLATFORM,Admin,,",
            "PLATFORM,' admin ',,",
            "PLATFORM,13800000000,,",
            "TENANT_ADMIN,admin,13800000000,",
            "TENANT_ADMIN,admin,,PLATFORM_ADMIN"
    })
    void rejectsInvalidAccount(String type, String username, String phone, String role) {
        assertThatThrownBy(() -> insert(type, username, phone, role))
                .isInstanceOf(DataIntegrityViolationException.class);
    }
}
