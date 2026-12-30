package com.iam.infrastructure;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

import static org.assertj.core.api.Assertions.assertThat;

class PlatformV2SchemaIT {
    private static final Set<String> INCREMENT = Set.of(
            "iam_org_state", "iam_org_node", "iam_store", "iam_member_node",
            "iam_permission_domain", "iam_permission", "iam_catalog_release",
            "iam_role_template", "iam_template_permission", "iam_access_role",
            "iam_role_domain", "iam_role_permission", "iam_member_grant", "iam_grant_node",
            "iam_delegated_role", "iam_authz_state", "iam_command_result");
    private static final String TABLES = """
            SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename
            """;
    private final String database = "m0_" + UUID.randomUUID().toString().replace("-", "");

    @Test
    void installBaselineThenIncrementAndRollBackSamples() throws Exception {
        // No Spring, Flyway, host port, shared volume or caller-supplied DSN.
        try (var pg = new GenericContainer<>("postgres:16")
                .withReuse(false)
                .withEnv("POSTGRES_DB", database)
                .withEnv("POSTGRES_PASSWORD", UUID.randomUUID().toString())
                .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*\\s", 2))) {
            pg.start();
            assertThat(psql(pg, "-c", """
                    SELECT current_database(), current_user, current_setting('server_version_num')::int / 10000,
                        (SELECT count(*) FROM pg_namespace WHERE nspname !~ '^pg_'
                           AND nspname NOT IN ('public', 'information_schema')),
                        (SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace),
                        (SELECT count(*) FROM pg_type WHERE typnamespace = 'public'::regnamespace),
                        (SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace)
                    """).getStdout().strip()).as("fresh PostgreSQL 16 database")
                    .isEqualTo(database + "|postgres|16|0|0|0|0");

            pg.copyFileToContainer(MountableFile.forHostPath(Path.of("../docs/iam-v1.sql")), "/tmp/iam-v1.sql");
            for (String script : List.of("schema.sql", "check-schema.sql")) {
                pg.copyFileToContainer(MountableFile.forClasspathResource("platform-v2/producer/" + script),
                        "/tmp/" + script);
            }
            psql(pg, "-f", "/tmp/iam-v1.sql");
            var baseline = psql(pg, "-c", TABLES).getStdout().lines().toList();
            assertThat(baseline).hasSize(22).doesNotContainAnyElementsOf(INCREMENT);
            // The baseline already includes V17.
            assertThat(psql(pg, "-c", """
                    SELECT count(*) FROM pg_constraint WHERE conrelid = 'iam_product'::regclass
                        AND conname = 'product_web_entry_pair' AND convalidated
                    """).getStdout().strip()).isEqualTo("1");

            psql(pg, "-f", "/tmp/schema.sql");
            var installed = psql(pg, "-c", TABLES).getStdout().lines().toList();
            assertThat(installed).containsAll(baseline);
            assertThat(installed.stream().filter(name -> !baseline.contains(name)).toList())
                    .containsExactlyInAnyOrderElementsOf(INCREMENT);

            // Preserve the seeded permission domain. Sequence advances are not transactional.
            assertThat(installed).allMatch(name -> name.matches("[a-z][a-z0-9_]*"));
            String counts = installed.stream().map(name -> "SELECT '" + name + "', count(*) FROM public." + name)
                    .collect(Collectors.joining(" UNION ALL ")) + " ORDER BY 1";
            String before = psql(pg, "-c", counts).getStdout();
            ExecResult sample = psql(pg, "-f", "/tmp/check-schema.sql");
            assertThat(sample.getStderr()).contains("V2 DDL checks passed");
            assertThat(sample.getStdout().lines().toList()).containsExactly("BEGIN", "DO", "ROLLBACK");
            assertThat(psql(pg, "-c", TABLES).getStdout().lines().toList()).isEqualTo(installed);
            assertThat(psql(pg, "-c", counts).getStdout()).isEqualTo(before);
        }
    }

    private ExecResult psql(GenericContainer<?> pg, String... args) throws Exception {
        var command = new ArrayList<>(List.of("psql", "-X", "-v", "ON_ERROR_STOP=1",
                "-h", "/var/run/postgresql", "-U", "postgres", "-d", database, "-A", "-t"));
        command.addAll(List.of(args));
        ExecResult result = pg.execInContainer(command.toArray(String[]::new));
        assertThat(result.getExitCode()).as("psql %s: %s", List.of(args), result.getStderr()).isZero();
        return result;
    }
}
