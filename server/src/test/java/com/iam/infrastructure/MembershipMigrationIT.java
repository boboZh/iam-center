package com.iam.infrastructure;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.common.SessionDigest;
import com.iam.support.ContainerIntegrationTest;
import com.iam.token.OutboxOperations;
import com.iam.token.RefreshTokenStore;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@TestPropertySource(properties = {"spring.flyway.target=11", "iam.refresh-session.archive-cron=-"})
class MembershipMigrationIT extends ContainerIntegrationTest {
    @Autowired DataSource source;
    @Autowired BootstrapMigration bootstrap;
    @Autowired V8__encrypt_wechat_secrets v8;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired RefreshSessionArchive archive;
    @Autowired OutboxOperations outbox;
    @Autowired RefreshTokenStore tokens;
    @MockitoSpyBean AuthStateCache cache;
    @MockitoSpyBean AuthStateTransactions locks;

    private Flyway migration(String schema, String target) {
        return Flyway.configure().dataSource(source).schemas(schema).callbacks(bootstrap)
                .javaMigrations(v8).target(target).load();
    }

    @Test
    void sqlBaselineMatchesV16MembershipMetadata(@Autowired org.springframework.transaction.support.TransactionTemplate tx)
            throws Exception {
        migration("migrated", "16").migrate();
        String baseline = Files.readString(Path.of("../docs/iam-v1.sql"));
        tx.executeWithoutResult(status -> {
            jdbc.execute("CREATE SCHEMA documented");
            jdbc.execute("SET LOCAL search_path TO documented");
            jdbc.execute(baseline);
        });
        var actual = membershipMetadata("migrated");
        assertThat(actual).isNotEmpty();
        assertThat(membershipMetadata("documented")).containsExactlyElementsOf(actual);
    }

    // 比较变更涉及的表、列、非空性、约束和索引定义，不依赖 DDL 的书写顺序。
    private List<String> membershipMetadata(String schema) {
        return jdbc.queryForList("""
                WITH tables AS (
                    SELECT oid,relname FROM pg_class WHERE relnamespace=?::regnamespace AND relname IN
                       ('iam_account_tenant','iam_recent_tenant','iam_refresh_session','iam_refresh_session_archive',
                        'iam_audit_log','iam_tenant_subscription','iam_product_admin')
                ), definitions AS (
                    SELECT relname || ' column ' || attname || ' ' || format_type(atttypid,atttypmod)
                        || ' ' || attnotnull AS definition
                    FROM tables t JOIN pg_attribute a ON a.attrelid=t.oid WHERE attnum>0 AND NOT attisdropped
                    UNION ALL
                    SELECT relname || ' constraint ' || pg_get_constraintdef(c.oid) || ' ' || convalidated
                    FROM tables t JOIN pg_constraint c ON c.conrelid=t.oid
                    UNION ALL
                    SELECT relname || ' index ' || pg_get_indexdef(indexrelid)
                    FROM tables t JOIN pg_index i ON i.indrelid=t.oid
                ) SELECT replace(definition, ? || '.', '') FROM definitions ORDER BY 1
                """, String.class, schema, schema);
    }

    @Test
    void emptySchemaKeepsOriginalKeysAndAddsIdentity() {
        var flyway = migration("empty_v12", "12");
        assertThat(flyway.migrate().migrationsExecuted).isEqualTo(12);
        assertThat(flyway.migrate().migrationsExecuted).isZero();
        assertThat(jdbc.queryForList("""
                SELECT conname FROM pg_constraint WHERE conrelid='empty_v12.iam_account_tenant'::regclass
                OR confrelid='empty_v12.iam_account_tenant'::regclass
                """, String.class)).contains("iam_account_tenant_pkey", "iam_account_tenant_account_id_tenant_id_key",
                "iam_recent_tenant_account_id_tenant_id_fkey", "iam_refresh_session_account_id_tenant_id_fkey",
                "iam_account_tenant_join_invitation_id_key", "membership_identity");
        assertThat(jdbc.queryForList("SELECT indexname FROM pg_indexes WHERE schemaname='empty_v12'", String.class))
                .contains("membership_search", "membership_order", "recent_membership", "refresh_membership",
                        "audit_membership", "rt_current", "rt_history");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM empty_v12.iam_auth_state_outbox", Integer.class)).isZero();
    }

    @Test
    void v13KeepsRemovedPreferenceAndOnlyRestrictsCurrentMembership() {
        migration("history", "12").migrate();
        UUID account = jdbc.queryForObject("""
                INSERT INTO history.iam_account(phone,display_name,account_type)
                VALUES ('13800002111','Former','PERSONAL') RETURNING account_id
                """, UUID.class);
        UUID tenant = jdbc.queryForObject("""
                INSERT INTO history.iam_tenant(tenant_code,tenant_name) VALUES ('acme','Acme') RETURNING tenant_id
                """, UUID.class);
        UUID old = jdbc.queryForObject("""
                INSERT INTO history.iam_account_tenant(account_id,tenant_id,status,removed_at)
                VALUES (?,?,'REMOVED',now()) RETURNING id
                """, UUID.class, account, tenant);
        jdbc.update("INSERT INTO history.iam_product(product_code,product_name) VALUES ('FORM','Form')");
        jdbc.update("INSERT INTO history.iam_recent_tenant(account_id,tenant_id,product_id) SELECT ?,?,id FROM history.iam_product",
                account, tenant);
        var upgrade = migration("history", "13");
        assertThatThrownBy(upgrade::migrate).hasStackTraceContaining("Invalid tenant preference membership");
        jdbc.update("UPDATE history.iam_recent_tenant SET membership_id=?", old);
        assertThat(upgrade.migrate().migrationsExecuted).isOne();
        String join = "INSERT INTO history.iam_account_tenant(account_id,tenant_id,status) VALUES (?,?,?) RETURNING id";
        UUID next = jdbc.queryForObject(join, UUID.class, account, tenant, "ACTIVE");
        assertThat(next).isNotEqualTo(old);
        assertThatThrownBy(() -> jdbc.queryForObject(join, UUID.class, account, tenant, "DISABLED"))
                .hasStackTraceContaining("membership_one_current");
        jdbc.update("UPDATE history.iam_account_tenant SET status='DISABLED' WHERE id=?", next);
        assertThatThrownBy(() -> jdbc.queryForObject(join, UUID.class, account, tenant, "ACTIVE"))
                .hasStackTraceContaining("membership_one_current");
        assertThatThrownBy(() -> jdbc.update("UPDATE history.iam_recent_tenant SET account_id=gen_random_uuid()"))
                .hasStackTraceContaining("recent_membership_fk");
        assertThat(jdbc.queryForObject("SELECT membership_id FROM history.iam_recent_tenant", UUID.class)).isEqualTo(old);
        assertThat(jdbc.queryForList("SELECT indexname FROM pg_indexes WHERE schemaname='history'", String.class))
                .contains("membership_history", "membership_one_current", "membership_search", "membership_order")
                .doesNotContain("iam_account_tenant_account_id_tenant_id_key");
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"14", "latest"})
    void scopedSessionsRequireMatchingMembership(String target) {
        String schema = "sessions_" + target;
        migration(schema, target).migrate();
        String prefix = schema + ".";
        UUID account = jdbc.queryForObject("INSERT INTO " + prefix + """
                iam_account(username,password_hash,display_name,account_type)
                VALUES ('local_admin','test','Admin','TENANT_ADMIN') RETURNING account_id
                """, UUID.class);
        UUID tenant = jdbc.queryForObject("INSERT INTO " + prefix + """
                iam_tenant(tenant_code,tenant_name) VALUES ('local','Local') RETURNING tenant_id
                """, UUID.class);
        UUID member = jdbc.queryForObject("INSERT INTO " + prefix + """
                iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN') RETURNING id
                """, UUID.class, account, tenant);
        String create = "INSERT INTO " + prefix + """
                iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,
                    audience,account_token_version,tenant_version,membership_version,idle_expires_at,absolute_expires_at)
                VALUES (gen_random_uuid(),?,?,?,'iam-admin-web','WEB','IAM_ADMIN',1,?,?,now()+interval '1 hour',now()+interval '1 day')
                """;
        assertThat(jdbc.update(create, account, tenant, member, 1, 1)).isOne();
        assertThatThrownBy(() -> jdbc.update(create, account, tenant, null, 1, 1))
                .hasStackTraceContaining("refresh_session_membership_scope");
        assertThatThrownBy(() -> jdbc.update(create, account, null, member, null, null))
                .hasStackTraceContaining("refresh_session_membership_scope");
        UUID other = jdbc.queryForObject("SELECT account_id FROM " + prefix + "iam_account WHERE account_type='PLATFORM'", UUID.class);
        assertThatThrownBy(() -> jdbc.update(create, other, tenant, member, 1, 1))
                .hasStackTraceContaining("refresh_membership_fk");
        assertThatThrownBy(() -> jdbc.update(create, account, tenant, member, 1, null))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class)
                .hasStackTraceContaining("check constraint").hasStackTraceContaining("iam_refresh_session_check");
    }

    @Test
    void preflightRejectsPendingProtectionAndOrphansBeforeDdl() {
        migration("invalid_v11", "11").migrate();
        var upgrade = migration("invalid_v11", "12");
        jdbc.update("INSERT INTO invalid_v11.iam_auth_state_guard(state_key,operation_id) VALUES ('iam:membership:old',gen_random_uuid())");
        assertThatThrownBy(upgrade::migrate).isInstanceOf(FlywayException.class).hasStackTraceContaining("Drain authorization");
        assertThat(jdbc.update("DELETE FROM invalid_v11.iam_auth_state_guard")).isOne();
        jdbc.update("INSERT INTO invalid_v11.iam_auth_state_outbox(state_key) VALUES ('iam:membership:old')");
        assertThatThrownBy(upgrade::migrate).hasStackTraceContaining("Drain authorization");
        assertThat(jdbc.update("DELETE FROM invalid_v11.iam_auth_state_outbox")).isOne();
        jdbc.execute("ALTER TABLE invalid_v11.iam_recent_tenant DROP CONSTRAINT iam_recent_tenant_account_id_tenant_id_fkey");
        jdbc.update("INSERT INTO invalid_v11.iam_product(product_code,product_name) VALUES ('OLD','old')");
        jdbc.update("""
                INSERT INTO invalid_v11.iam_recent_tenant(account_id,product_id,tenant_id)
                SELECT gen_random_uuid(),id,gen_random_uuid() FROM invalid_v11.iam_product
                """);
        assertThatThrownBy(upgrade::migrate).hasStackTraceContaining("Orphan tenant preference");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM information_schema.columns WHERE table_schema='invalid_v11' AND column_name='membership_id'
                """, Integer.class)).isZero();
    }

    @Test
    void upgradeRevokesOnlyTenantFamiliesAndClearsPendingReadsBeforeArchive() throws Exception {
        var mini = RegisteredClient.withId(UUID.randomUUID().toString()).clientId(ClientIds.newBusinessClientId())
                .authorizationGrantType(new AuthorizationGrantType("urn:iam:wechat-mini"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE).build();
        new JdbcRegisteredClientRepository(jdbc).save(mini);
        new ResourceDatabasePopulator(new ClassPathResource("membership-v11.sql")).execute(source);
        UUID sid = jdbc.queryForObject("""
                SELECT session_id FROM iam_refresh_session WHERE audience='FORM' AND status='ACTIVE'
                """, UUID.class);
        UUID revoked = jdbc.queryForObject("SELECT session_id FROM iam_refresh_session WHERE status='REVOKED'", UUID.class);
        jdbc.update("""
                INSERT INTO iam_refresh_token(token_hash,session_id,issued_at,expires_at,consumed_at)
                VALUES (?,?,now()-interval '1 hour',now()+interval '1 hour',now())
                """, SessionDigest.hash("consumed-fixture"), sid);
        String key = "iam:session:state:" + sid;
        String active = """
                {"status":"ACTIVE","idleExpiresAt":2400000000,"absoluteExpiresAt":2400003600}
                """;
        redis.opsForValue().set(key, active);
        String marker = cache.beginLookup(List.of(key));
        verifyBackup();
        String before = preservedData();
        var upgrade = migration("public", "12");
        assertThat(upgrade.migrate().migrationsExecuted).isOne();
        assertThat(upgrade.migrate().migrationsExecuted).isZero();
        assertThat(preservedData()).isEqualTo(before);
        assertThat(jdbc.queryForList("""
                SELECT m.status FROM iam_recent_tenant r JOIN iam_account_tenant m
                ON (m.id,m.account_id,m.tenant_id)=(r.membership_id,r.account_id,r.tenant_id)
                """, String.class)).containsExactlyInAnyOrder("ACTIVE", "REMOVED");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session WHERE tenant_id IS NOT NULL AND membership_id IS NULL
                AND status='REVOKED' AND revoked_at IS NOT NULL
                """, Integer.class)).isEqualTo(3);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_token JOIN iam_refresh_session s USING(session_id)
                WHERE s.tenant_id IS NOT NULL AND iam_refresh_token.revoked_at IS NOT NULL
                """, Integer.class)).isEqualTo(4);
        assertThat(jdbc.queryForObject("SELECT membership_id IS NULL FROM iam_refresh_session_archive", Boolean.class)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE retry_count=0", Integer.class))
                .isEqualTo(3);

        // 已消费旧 RT 在进入状态锁前即被拒绝，不重做撤销或清理。
        clearInvocations(locks);
        assertThatThrownBy(() -> tokens.refreshMini("consumed-fixture", mini))
                .isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED");
        verifyNoInteractions(locks);
        archive.archiveExpired();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session", Integer.class)).isEqualTo(4);
        doThrow(new RedisConnectionFailureException("fixture")).doCallRealMethod().when(cache).clearRetiredSession(sid);
        assertThatThrownBy(() -> outbox.retry(key)).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(jdbc.queryForObject("SELECT retry_count FROM iam_auth_state_outbox WHERE state_key=?", Integer.class, key))
                .isOne();
        Long oldestMillis = jdbc.queryForObject("""
                SELECT (extract(epoch FROM clock_timestamp() - min(created_at)) * 1000)::bigint
                FROM iam_auth_state_outbox
                """, Long.class);
        assertThat(oldestMillis).isNotNull();
        long retryStarted = System.nanoTime();
        outbox.retry(key);
        assertThat(redis.hasKey(key)).isFalse();
        assertThat(redis.hasKey("iam:pending-read:" + key)).isFalse();
        cache.recoverLookup(key, active, marker);
        assertThat(redis.hasKey(key)).isFalse();
        outbox.retryDue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox", Integer.class)).isZero();
        System.out.printf("M2 outbox initial=3 retry=1 oldest-ms=%d drained=0 recovery-us=%d%n",
                oldestMillis, (System.nanoTime() - retryStarted) / 1000);
        UUID known = UUID.randomUUID();
        UUID membership = jdbc.queryForObject("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,
                    audience,account_token_version,tenant_version,membership_version,created_at,idle_expires_at,absolute_expires_at)
                SELECT ?,account_id,tenant_id,id,'iam-admin-web','WEB','IAM_ADMIN',1,1,membership_version,
                    now()-interval '2 days',now()-interval '1 day',now()+interval '1 hour'
                FROM iam_account_tenant WHERE iam_role='TENANT_ADMIN' RETURNING membership_id
                """, UUID.class, known);
        archive.archiveExpired();
        assertThat(jdbc.queryForObject("SELECT membership_id FROM iam_refresh_session_archive WHERE session_id=?",
                UUID.class, known)).isEqualTo(membership);
        assertThat(jdbc.queryForObject("SELECT membership_id IS NULL FROM iam_refresh_session_archive WHERE session_id=?",
                Boolean.class, revoked)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_token WHERE session_id=?", Integer.class, revoked))
                .isZero();
        // 在同一份有历史任期、退场会话和已归档数据的 V11 夹具上完成剩余迁移。
        String afterCleanup = preservedData();
        var finalUpgrade = migration("public", "15");
        assertThat(finalUpgrade.migrate().migrationsExecuted).isEqualTo(3);
        assertThat(finalUpgrade.migrate().migrationsExecuted).isZero();
        assertThat(preservedData()).isEqualTo(afterCleanup);
        String oldInsert = """
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,
                    audience,account_token_version,tenant_version,membership_version,entitlement_version,
                    idle_expires_at,absolute_expires_at)
                SELECT gen_random_uuid(),m.account_id,m.tenant_id,m.id,?,'WECHAT_MINI','FORM',1,1,m.membership_version,
                    1,now()+interval '1 hour',now()+interval '1 day'
                FROM iam_account_tenant m JOIN iam_external_identity w USING(account_id) WHERE m.status='ACTIVE'
                """;
        assertThat(jdbc.update(oldInsert, mini.getClientId())).isOne();
        var v16 = migration("public", "16");
        assertThat(v16.migrate().migrationsExecuted).isOne();
        assertThat(v16.migrate().migrationsExecuted).isZero();
        // 回切时旧版仍可按原列集写入。
        assertThat(jdbc.update(oldInsert, mini.getClientId())).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session WHERE client_type='WECHAT_MINI' AND status='ACTIVE'
                """, Integer.class)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT count(wechat_binding_id) FROM iam_refresh_session", Integer.class)).isZero();
        assertThatThrownBy(() -> jdbc.update("UPDATE iam_refresh_session SET wechat_binding_id=gen_random_uuid() WHERE client_type='WEB'"))
                .hasStackTraceContaining("refresh_wechat_binding_scope");
        assertThat(jdbc.queryForList("SELECT roster_version FROM iam_tenant_subscription", Long.class)).containsExactly(1L);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_product_admin", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox", Integer.class)).isZero();
    }

    private String preservedData() {
        return jdbc.queryForObject("""
                SELECT jsonb_build_array(
                    (SELECT jsonb_agg(a ORDER BY account_id) FROM iam_account a),
                    (SELECT jsonb_agg(m ORDER BY id) FROM iam_account_tenant m),
                    (SELECT jsonb_agg(i ORDER BY invitation_id) FROM iam_tenant_invitation i),
                    (SELECT jsonb_agg(p ORDER BY invitation_id) FROM iam_invitation_product p),
                    (SELECT jsonb_agg(c ORDER BY registered_client_id) FROM iam_client_metadata c),
                    (SELECT jsonb_agg(w) FROM iam_external_identity w),
                    (SELECT jsonb_agg(to_jsonb(t)-'roster_version') FROM iam_tenant_subscription t),
                    (SELECT jsonb_agg(sso) FROM iam_sso_session sso),
                    (SELECT jsonb_agg(to_jsonb(r)-'membership_id' ORDER BY account_id) FROM iam_recent_tenant r),
                    (SELECT jsonb_agg(to_jsonb(h)-'membership_id') FROM iam_refresh_session_archive h),
                    (SELECT jsonb_agg(to_jsonb(s)-'membership_id' ORDER BY session_id) FROM iam_refresh_session s
                     WHERE tenant_id IS NULL OR revoke_reason='LOGOUT'),
                    (SELECT jsonb_agg(to_jsonb(rt) ORDER BY token_hash) FROM iam_refresh_token rt
                     JOIN iam_refresh_session s USING(session_id) WHERE tenant_id IS NULL OR revoke_reason='LOGOUT'),
                    (SELECT jsonb_agg(to_jsonb(r)-'revoked_at' ORDER BY token_hash) FROM iam_refresh_token r)
                )::text
                """, String.class);
    }

    private void verifyBackup() throws Exception {
        // 只在共享测试容器内对本类的独立数据库演练，不访问宿主数据库或持久化备份。
        String user = postgres.getUsername();
        String database = jdbc.queryForObject("SELECT current_database()", String.class);
        assertThat(database).matches("iam_it_[0-9]+");
        String backup = "/tmp/" + database + ".dump";
        String restored = database + "_restore";
        run("pg_dump", "-U", user, "-Fc", "-f", backup, database);
        run("createdb", "-U", user, restored);
        run("pg_restore", "-U", user, "-e", "-d", restored, backup);
        String counts = """
                SELECT (SELECT count(*) FROM flyway_schema_history WHERE success AND version IS NOT NULL),
                       (SELECT count(*) FROM iam_account), (SELECT count(*) FROM iam_account_tenant),
                       (SELECT count(*) FROM iam_refresh_session), (SELECT count(*) FROM iam_refresh_token),
                       (SELECT count(*) FROM iam_recent_tenant), (SELECT count(*) FROM iam_tenant_invitation)
                """;
        for (String db : List.of(database, restored)) {
            assertThat(run("psql", "-U", user, "-d", db, "-Atc", counts)).isEqualTo("11|4|3|4|5|2|2");
        }
    }

    private String run(String... command) throws Exception {
        var result = postgres.execInContainer(command);
        assertThat(result.getExitCode()).as("%s: %s", command[0], result.getStderr()).isZero();
        return result.getStdout().trim();
    }
}
