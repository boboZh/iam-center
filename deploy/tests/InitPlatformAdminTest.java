import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import org.testcontainers.containers.PostgreSQLContainer;
import java.sql.DriverManager;

public class InitPlatformAdminTest {
    interface Check { void run() throws Exception; }

    static void expectRefusal(Check operation) throws Exception {
        try {
            operation.run();
            throw new AssertionError("应拒绝操作");
        } catch (IllegalStateException | IllegalArgumentException expected) {
            // 拒绝前置条件不满足的操作。
        }
    }

    public static void main(String[] args) throws Exception {
        var encoder = new AccountPasswordEncoder();
        var policy = AccountPasswordPolicy.PLATFORM;
        String initial = policy.generate();
        String password = policy.generate();
        try (var pg = new PostgreSQLContainer<>("postgres:16")) {
            pg.start();
            try (var db = DriverManager.getConnection(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword());
                 var sql = db.createStatement()) {
                InitPlatformAdmin.requireOffline(db);
                try (var other = DriverManager.getConnection(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword())) {
                    expectRefusal(() -> InitPlatformAdmin.requireOffline(db));
                }
                sql.execute("""
                        CREATE TABLE iam_account(account_id uuid DEFAULT gen_random_uuid(), username text,
                          account_type text, platform_role text, status text, must_change_password boolean,
                          account_token_version bigint, password_hash text, updated_at timestamptz);
                        CREATE TABLE iam_refresh_session(account_id uuid);
                        CREATE TABLE iam_sso_session(account_id uuid)
                        """);
                try (var insert = db.prepareStatement("""
                        INSERT INTO iam_account VALUES (DEFAULT,'platform_admin','PLATFORM',
                          'PLATFORM_SUPER_ADMIN','ACTIVE',true,1,?,NULL)
                        """)) {
                    insert.setString(1, encoder.encode(policy, initial));
                    insert.executeUpdate();
                }
                expectRefusal(() -> InitPlatformAdmin.change(db, "short"));
                expectRefusal(() -> InitPlatformAdmin.change(db, initial));
                db.setAutoCommit(true);
                sql.execute("INSERT INTO iam_sso_session SELECT account_id FROM iam_account");
                expectRefusal(() -> InitPlatformAdmin.change(db, password));
                db.setAutoCommit(true);
                sql.execute("DELETE FROM iam_sso_session");
                InitPlatformAdmin.change(db, password);
                expectRefusal(() -> InitPlatformAdmin.change(db, policy.generate()));
                try (var row = sql.executeQuery("""
                        SELECT password_hash FROM iam_account WHERE NOT must_change_password
                          AND account_token_version = 2 AND updated_at IS NOT NULL
                        """)) {
                    if (!row.next() || !encoder.matches(password, row.getString(1))) throw new AssertionError();
                }
                System.out.println("PASS");
            }
        }
    }
}
