package com.iam.infrastructure;

import java.util.UUID;
import javax.sql.DataSource;

import com.iam.support.ContainerIntegrationTest;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class InvitationMigrationIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;

    @Test
    void publishedBaselineBuildsInEmptySchema(@Autowired DataSource source) throws Exception {
        String ddl = java.nio.file.Files.readString(java.nio.file.Path.of("../docs/iam-v1.sql"));
        try (var connection = source.getConnection(); var statement = connection.createStatement()) {
            connection.setAutoCommit(false);
            try {
                statement.execute("CREATE SCHEMA published");
                statement.execute("SET LOCAL search_path TO published");
                statement.execute(ddl);
                statement.execute("INSERT INTO iam_account(phone,display_name,account_type) VALUES ('13800001004','user','PERSONAL')");
                statement.execute("SELECT authentication_method FROM iam_sso_session CROSS JOIN iam_tenant_invitation LIMIT 0");
            } finally {
                connection.rollback();
            }
        }
    }

    @Test
    void upgradePreservesPersonalDataAndMarksHistoricalSso(@Autowired DataSource source,
            @Autowired BootstrapMigration callback, @Autowired V8__encrypt_wechat_secrets v8) {
        var config = Flyway.configure().dataSource(source).schemas("inv_upgrade").callbacks(callback).javaMigrations(v8);
        config.target("8").load().migrate();
        UUID user = jdbc.queryForObject("""
                INSERT INTO inv_upgrade.iam_account(phone,display_name,password_hash,account_type,platform_role)
                VALUES ('13800001001','employee','old-hash','PERSONAL','PLATFORM_ADMIN') RETURNING account_id
                """, UUID.class);
        jdbc.update("INSERT INTO inv_upgrade.iam_tenant(tenant_code,tenant_name) VALUES ('acme','Acme')");
        jdbc.update("INSERT INTO inv_upgrade.iam_account_tenant(account_id,tenant_id) SELECT ?,tenant_id FROM inv_upgrade.iam_tenant", user);
        jdbc.update("INSERT INTO inv_upgrade.iam_external_identity(account_id,provider,app_id,openid) VALUES (?,'WECHAT_MINI','wx-test','open')", user);
        jdbc.update("""
                INSERT INTO inv_upgrade.iam_sso_session(session_hash,account_id,account_token_version,idle_expires_at,absolute_expires_at)
                VALUES (repeat('a',64),?,1,now()+interval '1 hour',now()+interval '2 hours')
                """, user);
        String snapshot = """
                SELECT to_jsonb(a) AS account,to_jsonb(m) AS membership,to_jsonb(w) AS wechat
                FROM inv_upgrade.iam_account a JOIN inv_upgrade.iam_account_tenant m USING(account_id)
                JOIN inv_upgrade.iam_external_identity w USING(account_id)
                """;
        var before = jdbc.queryForMap(snapshot);
        var upgrade = config.target("9").load();
        assertThat(upgrade.migrate().migrationsExecuted).isOne();
        assertThat(jdbc.queryForMap(snapshot)).isEqualTo(before);
        assertThat(jdbc.queryForObject("SELECT authentication_method FROM inv_upgrade.iam_sso_session", String.class))
                .isEqualTo("UNKNOWN");
        assertThat(upgrade.migrate().migrationsExecuted).isZero();
        assertThat(config.target("10").load().migrate().migrationsExecuted).isOne();
        assertThat(jdbc.queryForObject("SELECT join_invitation_id IS NULL FROM inv_upgrade.iam_account_tenant",
                Boolean.class)).isTrue();
        assertThat(jdbc.queryForMap(snapshot.replace("to_jsonb(m)", "(to_jsonb(m)-'join_invitation_id')")))
                .isEqualTo(before);
        UUID product = jdbc.queryForObject("""
                INSERT INTO inv_upgrade.iam_product(product_code,product_name) VALUES ('OLD','Old') RETURNING id
                """, UUID.class);
        jdbc.update("""
                INSERT INTO inv_upgrade.iam_tenant_invitation(tenant_id,phone,inviter_account_id,token_hash,target_product_id)
                SELECT tenant_id,'13800001001',?,repeat('a',64),? FROM inv_upgrade.iam_tenant WHERE tenant_code='acme'
                """, user, product);
        assertThat(config.target("11").load().migrate().migrationsExecuted).isOne();
        assertThat(jdbc.queryForList("""
                SELECT product_id FROM inv_upgrade.iam_invitation_product
                JOIN inv_upgrade.iam_tenant_invitation USING(invitation_id) WHERE position=1 AND status='PENDING'
                """, UUID.class)).containsExactly(product);
    }

    @Test
    void onlyPersonalWithoutForcedChangeCanOmitPassword() {
        jdbc.update("INSERT INTO iam_account(phone,display_name,account_type) VALUES ('13800001002','employee','PERSONAL')");
        for (String type : new String[]{"TENANT_ADMIN","PLATFORM"}) {
            assertThatThrownBy(() -> jdbc.update("INSERT INTO iam_account(username,display_name,account_type) VALUES ('dedicated','admin',?)", type))
                    .isInstanceOf(DataIntegrityViolationException.class);
        }
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_account SET must_change_password=true WHERE phone='13800001002'"))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void pendingIsUniqueAndTerminalFieldsMustAgree() {
        UUID tenant = jdbc.queryForObject("INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('invite','Invite') RETURNING tenant_id", UUID.class);
        String insert = """
                INSERT INTO iam_tenant_invitation(tenant_id,phone,token_hash,inviter_account_id)
                SELECT ?,'13800001003',?,account_id FROM iam_account WHERE username='platform_admin'
                """;
        jdbc.update(insert, tenant, "a".repeat(64));
        assertThat(jdbc.queryForObject("SELECT expires_at-created_at=interval '7 days' FROM iam_tenant_invitation", Boolean.class)).isTrue();
        assertThatThrownBy(() -> jdbc.update(insert, tenant, "b".repeat(64))).isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_tenant_invitation SET status='ACCEPTED'")).isInstanceOf(DataIntegrityViolationException.class);
        jdbc.update("UPDATE iam_tenant_invitation SET status='REVOKED',revoked_at=now()");
        assertThatThrownBy(() -> jdbc.update(insert, tenant, "raw-link")).isInstanceOf(DataIntegrityViolationException.class);
        assertThat(jdbc.update(insert, tenant, "b".repeat(64))).isOne();
    }
}
