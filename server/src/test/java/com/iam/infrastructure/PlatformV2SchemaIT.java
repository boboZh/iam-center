package com.iam.infrastructure;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.testcontainers.utility.MountableFile;

import static org.assertj.core.api.Assertions.assertThat;

class PlatformV2SchemaIT extends ContainerIntegrationTest {

    private static final String SOCKET = "/var/run/postgresql";
    private static final Set<String> V2_TABLES = Set.of(
            "iam_org_state", "iam_org_node", "iam_store", "iam_member_node",
            "iam_permission_domain", "iam_permission", "iam_catalog_release",
            "iam_role_template", "iam_template_permission", "iam_access_role",
            "iam_role_domain", "iam_role_permission", "iam_member_grant", "iam_grant_node",
            "iam_delegated_role", "iam_authz_state", "iam_command_result");

    // Never use the application's Flyway database or a host DSN for the design scripts.
    private final String database = "v2_" + UUID.randomUUID().toString().replace("-", "");

    @Test
    void installDesignInFreshDatabaseAndRollBackSamples() throws Exception {
        var create = postgres.execInContainer("createdb", "-h", SOCKET, "-U", postgres.getUsername(),
                "-T", "template0", database);
        assertThat(create.getExitCode()).as("createdb: %s", create.getStderr()).isZero();
        assertThat(query("""
                SELECT current_database(), current_setting('server_version_num')::int / 10000,
                       inet_server_addr() IS NULL, count(*)
                FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
                WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
                """)).isEqualTo(database + "|16|t|0");

        // 02-database §4. The baseline already contains the V17 product Web entry.
        runScript("iam-v1.sql");
        var baseline = tables();
        assertThat(baseline).contains("iam_product", "iam_tenant").doesNotContainAnyElementsOf(V2_TABLES);
        assertThat(query("""
                SELECT count(*) FROM pg_constraint
                WHERE conrelid = 'iam_product'::regclass AND conname = 'product_web_entry_pair'
                """)).isEqualTo("1");

        runScript("platform-v2/schema.sql");
        var installed = new HashSet<>(baseline);
        installed.addAll(V2_TABLES);
        assertThat(tables()).isEqualTo(installed);

        var checks = runScript("platform-v2/check-schema.sql");
        assertThat(checks.lines().toList()).containsExactly("BEGIN", "DO", "ROLLBACK");
        assertThat(tables()).isEqualTo(installed);
        // The management domain is seeded by schema.sql, outside the sample transaction.
        assertThat(query("""
                SELECT product_id, business_product_id IS NULL, catalog_version FROM iam_permission_domain
                """)).isEqualTo("00000000-0000-0000-0000-000000000001|t|1");
        query("""
                DO $$
                DECLARE tbl regclass; has_rows boolean;
                BEGIN
                  FOR tbl IN SELECT oid FROM pg_class
                             WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r','p')
                               AND relname <> 'iam_permission_domain'
                  LOOP
                    EXECUTE format('SELECT EXISTS (SELECT FROM %s)', tbl) INTO has_rows;
                    IF has_rows THEN RAISE EXCEPTION 'sample rows remain in %', tbl; END IF;
                  END LOOP;
                END $$;
                """);
    }

    private Set<String> tables() throws Exception {
        return query("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
                .lines().collect(Collectors.toSet());
    }

    private String runScript(String relativePath) throws Exception {
        var source = Path.of("..", "docs", relativePath).toAbsolutePath().normalize();
        var target = "/tmp/" + source.getFileName();
        postgres.copyFileToContainer(MountableFile.forHostPath(source), target);
        return psql("-f", target);
    }

    private String query(String sql) throws Exception {
        return psql("-c", sql);
    }

    private String psql(String option, String argument) throws Exception {
        var result = postgres.execInContainer("psql", "-X", "-v", "ON_ERROR_STOP=1",
                "-h", SOCKET, "-U", postgres.getUsername(), "-d", database, "-A", "-t", option, argument);
        assertThat(result.getExitCode()).as("psql %s: %s", option, result.getStderr()).isZero();
        return result.getStdout().strip();
    }
}
