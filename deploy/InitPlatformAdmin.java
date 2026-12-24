import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;

import java.io.Console;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Properties;
import java.util.UUID;

/** 仅限本机 V3 引导后的首次换密。 */
public class InitPlatformAdmin {
    public static void main(String[] args) throws Exception {
        Console console = System.console();
        if (console == null) {
            System.err.println("请在交互终端执行，不支持管道传入密码。");
            System.exit(1);
        }
        Properties env = new Properties();
        try (var input = Files.newInputStream(Path.of("../.env"))) {
            env.load(input);
        }
        int port = Integer.parseInt(env.getProperty("DB_PORT", "15432"));
        String url = "jdbc:postgresql://127.0.0.1:" + port + "/iam_center";
        try (Connection db = DriverManager.getConnection(url, "iam", env.getProperty("DB_PASSWORD"))) {
            requireOffline(db);
            String password = readPassword(console);
            requireOffline(db);
            change(db, password);
            console.printf("platform_admin 首次换密成功。启动后端后，请从平台管理入口登录。%n");
        } catch (IllegalArgumentException | IllegalStateException error) {
            System.err.println(error.getMessage());
            System.exit(1);
        } catch (SQLException error) {
            System.err.println("数据库操作异常，请核实数据库状态。SQLState=" + error.getSQLState());
            System.exit(1);
        }
    }

    static void requireOffline(Connection db) throws SQLException {
        try (var statement = db.createStatement();
             var rows = statement.executeQuery("""
                     SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
                       AND usename = current_user AND pid <> pg_backend_pid() LIMIT 1
                     """)) {
            if (rows.next()) {
                throw new IllegalStateException("请先停止 Java 后端并断开其他 iam 数据库连接。");
            }
        }
    }

    static String readPassword(Console console) {
        console.printf("新密码 16～32 位，须含大写、小写、数字及符号 !@#$%%^&*()-_=+%n");
        char[] first = console.readPassword("新密码：");
        char[] second = null;
        try {
            if (first == null) throw new IllegalArgumentException("已取消。");
            second = console.readPassword("确认新密码：");
            if (!Arrays.equals(first, second)) throw new IllegalArgumentException("两次输入不一致。");
            return new String(first);
        } finally {
            if (first != null) Arrays.fill(first, '\0');
            if (second != null) Arrays.fill(second, '\0');
        }
    }

    static void change(Connection db, String password) throws SQLException {
        var encoder = new AccountPasswordEncoder();
        String hash = encoder.encode(AccountPasswordPolicy.PLATFORM, password);
        db.setAutoCommit(false);
        try {
            UUID id;
            try (var query = db.prepareStatement("""
                    SELECT account_id, password_hash FROM iam_account a
                    WHERE username = 'platform_admin' AND account_type = 'PLATFORM'
                      AND platform_role = 'PLATFORM_SUPER_ADMIN' AND status = 'ACTIVE'
                      AND must_change_password AND account_token_version = 1
                      AND NOT EXISTS (SELECT 1 FROM iam_refresh_session WHERE account_id = a.account_id)
                      AND NOT EXISTS (SELECT 1 FROM iam_sso_session WHERE account_id = a.account_id)
                    FOR UPDATE NOWAIT
                    """); var row = query.executeQuery()) {
                if (!row.next()) throw new IllegalStateException("账号不符合首次换密条件，未更新。");
                id = row.getObject(1, UUID.class);
                if (encoder.matches(password, row.getString(2))) {
                    throw new IllegalArgumentException("新密码不能与引导密码相同。");
                }
            }
            try (var update = db.prepareStatement("""
                    UPDATE iam_account SET password_hash = ?, must_change_password = false,
                      account_token_version = account_token_version + 1, updated_at = now()
                    WHERE account_id = ? AND platform_role = 'PLATFORM_SUPER_ADMIN' AND must_change_password
                    """)) {
                update.setString(1, hash);
                update.setObject(2, id);
                if (update.executeUpdate() != 1) throw new IllegalStateException("更新行数异常，已取消。");
            }
            db.commit();
        } catch (SQLException | RuntimeException failure) {
            db.rollback();
            throw failure;
        }
    }
}
