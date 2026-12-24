package com.iam.auth;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/** 单独以 -Dit.test=PortalBrowserE2E 运行。浏览器和 Nginx 使用隔离的本地 HTTPS 端口。 */
class PortalBrowserE2E extends WebAuthFixture {
    private static final int HTTPS_PORT = availablePort();
    @TempDir Path tempRoot;

    private static int availablePort() {
        // 避开 Docker 和 Spring 随后会分配的动态端口段。
        for (int attempt = 0; attempt < 10; attempt++) {
            int port = ThreadLocalRandom.current().nextInt(18000, 28000);
            try (var socket = new ServerSocket(port, 1, InetAddress.getByName("127.0.0.1"))) {
                return socket.getLocalPort();
            } catch (BindException occupied) {
                continue;
            } catch (IOException unavailable) {
                throw new IllegalStateException(unavailable);
            }
        }
        throw new IllegalStateException("无可用的 Portal 测试端口");
    }

    @DynamicPropertySource
    static void browserIssuer(DynamicPropertyRegistry properties) {
        properties.add("iam.issuer", () -> "https://auth.iam.test:" + HTTPS_PORT);
    }

    private Process startNode(String... args) throws IOException {
        var command = new java.util.ArrayList<String>();
        command.add("node");
        command.addAll(java.util.List.of(args));
        var builder = new ProcessBuilder(command)
                .redirectError(ProcessBuilder.Redirect.INHERIT).redirectOutput(ProcessBuilder.Redirect.INHERIT);
        // Playwright 也在系统临时目录创建浏览器资料和测试产物。强制结束后由 JUnit 统一回收。
        for (String name : java.util.List.of("TMPDIR", "TEMP", "TMP")) {
            builder.environment().put(name, tempRoot.toString());
        }
        return builder.start();
    }

    private void browser(String scenario, String entry) throws Exception {
        var input = new LinkedHashMap<String, Object>();
        input.put("scenario", scenario);
        input.put("params", parameters(entry));
        input.put("identifier", "forced".equals(scenario) ? "demo_admin" : phone);
        input.put("password", password);
        input.put("replacement", com.iam.identity.AccountPasswordPolicy.TENANT_ADMIN.generate());
        input.put("serverPort", port);
        input.put("httpsPort", HTTPS_PORT);
        var process = startNode("../web/apps/portal/tests/browser.cjs");
        try {
            // 临时凭证只通过标准输入传递，不写入命令行或测试输出。
            json.writeValue(process.getOutputStream(), input);
            assertThat(process.waitFor(60, TimeUnit.SECONDS)).isTrue();
            assertThat(process.exitValue()).as(scenario).isZero();
        } finally {
            stopBrowser(process);
        }
    }

    private static void stopBrowser(Process node) {
        if (!node.isAlive()) return;
        // Node 退出后无法再枚举它的后代。先停直接子进程，避免 Nginx 主进程重启已终止的 worker。
        var descendants = new LinkedHashSet<>(node.children().toList());
        node.descendants().forEach(descendants::add);
        node.destroyForcibly();
        descendants.forEach(ProcessHandle::destroyForcibly);
        var exits = descendants.stream().map(ProcessHandle::onExit).toArray(CompletableFuture<?>[]::new);
        CompletableFuture.allOf(node.onExit(), CompletableFuture.allOf(exits)).orTimeout(10, TimeUnit.SECONDS).join();
    }

    @Test
    void cleanupReleasesGatewayPort() throws Exception {
        Files.createDirectory(tempRoot.resolve("logs"));
        Files.writeString(tempRoot.resolve("test.conf"), """
                daemon off; pid nginx.pid; events {}
                http { server { listen 127.0.0.1:%d; } }
                """.formatted(HTTPS_PORT));
        var node = startNode("-e", """
                const tmp = require('node:os').tmpdir()
                require('node:fs').writeFileSync(require('node:path').join(process.argv[2], 'node-tmp'), tmp)
                require('node:child_process').spawn('nginx', process.argv.slice(1), { stdio: 'inherit' })
                """, "--", "-p", tempRoot + "/", "-c", "test.conf", "-e", "stderr");
        try {
            await().atMost(5, TimeUnit.SECONDS).until(() -> node.children()
                    .anyMatch(nginx -> nginx.children().findAny().isPresent()));
        } finally {
            stopBrowser(node);
        }
        assertThat(node.isAlive()).isFalse();
        assertThat(Files.readString(tempRoot.resolve("node-tmp"))).isEqualTo(tempRoot.toString());
        try (var socket = new ServerSocket(HTTPS_PORT, 1, InetAddress.getByName("127.0.0.1"))) {
            assertThat(socket.getLocalPort()).isEqualTo(HTTPS_PORT);
        }
    }

    @Test
    void adminBffToPortalLogout() throws Exception {
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN' WHERE account_id=?", account);
        browser("bff-platform", "platform");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND revoke_reason='LOGOUT'",
                Integer.class, account)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NOT NULL",
                Integer.class, account)).isOne();
    }

    @Test
    void tenantBffLogoutAll() throws Exception {
        var tenant = tenant("TENANT_ADMIN", 0);
        browser("bff-tenant", "tenant");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND tenant_id=? AND status='REVOKED'
                """, Integer.class, account, tenant)).isOne();
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(2L);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL",
                Integer.class, account)).isZero();
    }

    @Test
    void noPreSession() throws Exception {
        browser("missing", "business");
    }

    @Test
    void businessLogin() throws Exception {
        tenant("MEMBER", 0);
        browser("login", "business");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL",
                Integer.class, account)).isOne();
    }

    @Test
    void platformLogin() throws Exception {
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_ADMIN' WHERE account_id=?", account);
        browser("platform", "platform");
    }

    @Test
    void forcedChange() throws Exception {
        tenant("TENANT_ADMIN", 0);
        jdbc.update("UPDATE iam_account SET account_type='TENANT_ADMIN', phone=NULL, username='demo_admin',"
                + "must_change_password=true WHERE account_id=?", account);
        browser("forced", "tenant");
        assertThat(jdbc.queryForMap("SELECT account_token_version, must_change_password FROM iam_account WHERE account_id=?", account))
                .containsEntry("account_token_version", 2L).containsEntry("must_change_password", false);
    }

    @Test
    void selfChange() throws Exception {
        tenant("MEMBER", 0);
        browser("self", "business");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(2L);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL",
                Integer.class, account)).isZero();
    }

    @Test
    void adminConfirmation() throws Exception {
        tenant("TENANT_ADMIN", 0);
        var selected = tenant("TENANT_ADMIN", 1);
        tenant("MEMBER", 2);
        jdbc.update("UPDATE iam_tenant SET tenant_name='南区' WHERE tenant_id=?", selected);
        browser("confirm", "tenant");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account)).isOne();
        assertThat(jdbc.queryForList("SELECT attributes::jsonb->>'tenant_id' FROM oauth2_authorization WHERE principal_name=?",
                String.class, phone)).containsExactly(selected.toString(), selected.toString());
    }

    @Test
    void logoutOnlyRevokesCurrentSso() throws Exception {
        tenant("MEMBER", 0);
        var other = portal.create(account, 1);
        browser("logout", "business");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NOT NULL",
                Integer.class, account)).isOne();
        assertThat(portal.readIdentity(other.cookie()).account()).isEqualTo(account);
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isOne();
    }

    @Test
    void deniedLogin() throws Exception {
        browser("denied", "business");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account)).isZero();
    }
}
