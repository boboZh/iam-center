package com.iam.auth;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static com.iam.org.affiliation.GrantScope.IAM;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/** 单独以 -Dit.test=PortalBrowserE2E 运行。浏览器和 Nginx 使用隔离的本地 HTTPS 端口。 */
@ActiveProfiles("dev")
@TestPropertySource(properties = "iam.sms.resend-seconds=1")
class PortalBrowserE2E extends WebAuthFixture {
    @Autowired MockSmsGateway gateway;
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
        browser(scenario, entry, java.util.Map.of());
    }

    private void browser(String scenario, String entry, java.util.Map<String, String> fixtures) throws Exception {
        var input = new LinkedHashMap<String, Object>();
        input.put("fixtures", fixtures);
        input.put("scenario", scenario);
        input.put("params", parameters(entry));
        input.put("identifier", "business".equals(entry) ? phone : username);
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
    void adminEntry() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        browser("admin-entry", "platform");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL",
                Integer.class, account)).isZero();
    }

    @Test
    void adminTenantEntry() throws Exception {
        tenantAdmin();
        jdbc.update("DELETE FROM iam_tenant_subscription WHERE product_id=?", product);
        browser("admin-tenant-entry", "tenant");
        assertThat(jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, account)).isEqualTo(2L);
    }

    @Test
    void adminTenants() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('GUIDED','引导开通')");
        browser("admin-tenants", "platform");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant t JOIN iam_tenant_subscription s USING(tenant_id)
                JOIN iam_product p ON p.id=s.product_id
                WHERE t.tenant_code='orchid' AND p.product_code='GUIDED' AND s.status='ACTIVE'
                  AND s.entitlement_version=1 AND s.roster_version=1 AND s.expires_at IS NULL
                  AND NOT EXISTS (SELECT FROM iam_product_admin g WHERE g.tenant_id=t.tenant_id)
                """, Integer.class)).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant t JOIN iam_account_tenant m USING(tenant_id) JOIN iam_account a USING(account_id)
                WHERE tenant_code='orchid' AND tenant_name='兰庭' AND t.status='ACTIVE' AND username='orchid_admin'
                AND a.must_change_password AND m.iam_role='TENANT_ADMIN'
                """, Integer.class)).isOne();
    }

    @Test
    void adminProducts() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("UPDATE iam_product SET product_name='入口专测' WHERE id=?", product);
        browser("admin-products", "platform", java.util.Map.of("web", web.getClientId()));
        assertThat(jdbc.queryForObject("SELECT entry_url FROM iam_product WHERE id=?", String.class, product))
                .isEqualTo("https://app.test/start");
        assertThat(jdbc.queryForObject("SELECT product_name FROM iam_product WHERE product_code='QC_STORES' AND status='ACTIVE'",
                String.class)).isEqualTo("巡店检查");
    }

    @Test
    void adminSubscriptions() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        var tenant = subscribedTenant();
        jdbc.update("UPDATE iam_tenant SET tenant_name='青禾' WHERE tenant_id=?", tenant);
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('A_SUB','订阅专测')");
        browser("admin-subscriptions", "platform");
        assertThat(jdbc.queryForObject("""
                SELECT entitlement_version FROM iam_tenant_subscription s JOIN iam_product p ON p.id=s.product_id
                WHERE tenant_id=? AND product_code='A_SUB' AND s.status='ACTIVE' AND expires_at IS NULL
                AND starts_at='2025-01-01T00:00:00Z'
                """, Long.class, tenant)).isEqualTo(3L);
    }

    @Test
    void adminSubscriptionRace() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        var tenant = subscribedTenant();
        jdbc.update("UPDATE iam_tenant SET tenant_name='云杉并发' WHERE tenant_id=?", tenant);
        jdbc.update("UPDATE iam_product SET product_name='并发专测' WHERE id=?", product);
        jdbc.update("""
                UPDATE iam_tenant_subscription SET starts_at='2025-01-01T00:00:00Z', expires_at='2035-01-01T00:00:00Z'
                WHERE tenant_id=? AND product_id=?
                """, tenant, product);
        browser("admin-subscription-race", "platform");
        assertThat(jdbc.queryForObject("""
                SELECT entitlement_version FROM iam_tenant_subscription
                WHERE tenant_id=? AND product_id=? AND status='ACTIVE' AND starts_at='2025-01-01T00:00:00Z'
                    AND expires_at='2036-01-01T00:00:00Z'
                """, Long.class, tenant, product)).isEqualTo(4L);
    }

    @Test
    void adminAccounts() throws Exception {
        platformAccount("PLATFORM_SUPER_ADMIN");
        var target = jdbc.queryForObject("""
                INSERT INTO iam_account(display_name,phone,password_hash,account_type)
                VALUES ('解绑专测','13611114444','test','PERSONAL') RETURNING account_id
                """, java.util.UUID.class);
        jdbc.update("INSERT INTO iam_external_identity(account_id,provider,app_id,openid) VALUES (?,'WECHAT_MINI','wx-test','admin-ui')", target);
        jdbc.update("""
                INSERT INTO iam_account(display_name,phone,password_hash,account_type)
                VALUES ('账号管理专测','13611115555','test','PERSONAL')
                """);
        browser("admin-accounts", "platform");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_external_identity WHERE account_id=?", Integer.class, target)).isZero();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account WHERE phone='13611115555' AND NOT must_change_password
                AND status='ACTIVE' AND platform_role IS NULL
                """, Integer.class)).isOne();
    }

    @Test
    void adminInvitation() throws Exception {
        var tenant = tenantAdmin();
        var number = Long.toString(PHONES.incrementAndGet());
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('NO_ENTRY','无入口产品')");
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at)
                SELECT ?,id,? FROM iam_product WHERE product_code='NO_ENTRY'
                """, tenant, java.sql.Timestamp.from(clock.instant().minusSeconds(30)));
        jdbc.update("UPDATE iam_product SET default_web_client_id=?, entry_url=? WHERE id=?",
                web.getClientId(), "https://app.test/start", product);
        var input = new LinkedHashMap<String, Object>();
        input.put("scenario", "admin-invitation");
        input.put("params", parameters("tenant"));
        input.put("business", parameters("business"));
        input.put("identifier", username);
        input.put("password", password);
        input.put("number", number);
        input.put("product", product);
        input.put("tenant", tenant);
        input.put("clientSecret", clientSecret);
        input.put("replacement", com.iam.identity.AccountPasswordPolicy.PERSONAL.generate());
        input.put("serverPort", port);
        input.put("httpsPort", HTTPS_PORT);
        System.out.println("Invitation test gateway port " + HTTPS_PORT);
        var process = startNode("../web/apps/portal/tests/browser.cjs", "invitation");
        try (var pipe = process.outputWriter(java.nio.charset.StandardCharsets.UTF_8)) {
            // 仅用测试进程的标准输入交付模拟短信，不增加 HTTP 取码入口。
            pipe.write(json.writeValueAsString(input));
            pipe.newLine();
            pipe.flush();
            for (var purpose : java.util.List.of(SmsPurpose.ACCEPT_INVITATION, SmsPurpose.SET_PASSWORD,
                    SmsPurpose.LOGIN, SmsPurpose.RESET_PASSWORD)) {
                String code = await().atMost(25, TimeUnit.SECONDS).until(() -> {
                    if (!process.isAlive()) throw new IllegalStateException("浏览器提前退出 " + purpose);
                    return gateway.take(number, purpose);
                }, java.util.Objects::nonNull);
                if (purpose == SmsPurpose.ACCEPT_INVITATION) {
                    assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE phone=?", Integer.class, number)).isZero();
                }
                if (purpose == SmsPurpose.SET_PASSWORD) {
                    assertThat(jdbc.queryForObject("SELECT password_hash IS NULL FROM iam_account WHERE phone=?",
                            Boolean.class, number)).isTrue();
                }
                pipe.write(code);
                pipe.newLine();
                pipe.flush();
            }
            assertThat(process.waitFor(20, TimeUnit.SECONDS)).isTrue();
            assertThat(process.exitValue()).isZero();
        } finally {
            stopBrowser(process);
        }
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                JOIN iam_recent_tenant r ON r.account_id=a.account_id AND r.tenant_id=m.tenant_id
                WHERE m.tenant_id=? AND r.product_id=? AND a.phone=? AND a.account_type='PERSONAL'
                AND a.password_hash IS NOT NULL AND a.account_token_version=3 AND NOT a.must_change_password
                AND m.iam_role='MEMBER' AND m.status='ACTIVE' AND i.status='ACCEPTED' AND i.accepted_account_id=a.account_id
                AND NOT EXISTS (SELECT FROM iam_product_admin g WHERE g.membership_id=m.id)
                """, Integer.class, tenant, product, number)).isOne();
    }

    @Test
    void adminMembers() throws Exception {
        var tenant = tenantAdmin();
        jdbc.update("INSERT INTO iam_account(phone,display_name,account_type) VALUES ('13500001111','成员专测','PERSONAL')");
        jdbc.update("""
                INSERT INTO iam_account_tenant(tenant_id,account_id,member_name)
                SELECT ?,account_id,'成员专测' FROM iam_account WHERE phone='13500001111'
                """, tenant);
        browser("admin-members", "tenant");
        assertThat(jdbc.queryForObject("""
                SELECT membership_version FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                WHERE tenant_id=? AND phone='13500001111' AND m.status='REMOVED' AND iam_role='MEMBER'
                AND removed_at IS NOT NULL AND password_hash IS NULL
                """, Long.class, tenant)).isEqualTo(4L);
    }

    @Test
    void adminClients() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        jdbc.update("INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','填报专测'),('POS','收银专测')");
        browser("admin-clients", "platform");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM oauth2_registered_client c JOIN iam_client_metadata m ON m.registered_client_id=c.id
                WHERE (client_name='业务网站专测' AND redirect_uris='https://app.test/second' AND client_secret LIKE '{bcrypt}%')
                OR (client_name='小程序专测' AND wechat_app_id='wx-ui-updated' AND client_secret IS NULL
                    AND wechat_app_secret_key_version=1 AND wechat_app_secret_ciphertext <> 'mock-replacement'
                    AND product_id=(SELECT id FROM iam_product WHERE product_code='POS'))
                """, Integer.class)).isEqualTo(2);
    }

    @Test
    void adminKeys() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        var previous = jdbc.queryForObject("SELECT kid FROM iam_jwk_key WHERE status='ACTIVE'", String.class);
        browser("admin-keys", "platform");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_jwk_key WHERE status='ACTIVE'", Integer.class)).isOne();
        assertThat(jdbc.queryForObject("SELECT status FROM iam_jwk_key WHERE kid=?", String.class, previous)).isEqualTo("VERIFY_ONLY");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='KEY_ROTATE' AND result='SUCCESS'",
                Integer.class, account)).isOne();
    }

    @Test
    void adminAudit() throws Exception {
        platformAccount("PLATFORM_AUDITOR");
        browser("admin-audit", "platform");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='AUDIT_LIST' AND result='SUCCESS'
                """, Integer.class, account)).isGreaterThanOrEqualTo(3);
    }

    @Test
    void adminOperations() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        var retry = "iam:tenant:" + subscribedTenant();
        var recover = "iam:tenant:" + subscribedTenant();
        jdbc.update("INSERT INTO iam_auth_state_outbox(state_key,retry_count) VALUES (?,12)", retry);
        jdbc.update("""
                INSERT INTO iam_auth_state_guard(state_key,operation_id,created_at)
                VALUES (?,?,now()-interval '10 minutes')
                """, recover, java.util.UUID.randomUUID());
        browser("admin-operations", "platform", java.util.Map.of("retry", retry, "recover", recover));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?", Integer.class, recover)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE state_key=?", Integer.class, retry)).isZero();
        for (String key : java.util.List.of(retry,recover)) {
            assertThat(redis.opsForValue().get(key)).contains("ACTIVE");
        }
        assertThat(jdbc.queryForList("""
                SELECT action FROM iam_audit_log WHERE actor_id=? AND result='SUCCESS'
                AND action IN ('OUTBOX_RETRY','GUARD_RECOVER')
                """, String.class, account)).containsExactlyInAnyOrder("OUTBOX_RETRY","GUARD_RECOVER");
    }

    @Test
    void adminJourney() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        browser("admin-journey", "platform");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant JOIN iam_tenant_subscription USING(tenant_id) WHERE tenant_code='journey'
                """, Integer.class)).isZero();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant t JOIN iam_account_tenant m USING(tenant_id)
                JOIN iam_account a USING(account_id)
                WHERE t.tenant_code='journey' AND m.removed_at IS NULL
                AND a.username='journey_admin' AND NOT a.must_change_password AND m.iam_role='TENANT_ADMIN'
                """, Integer.class)).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_tenant_invitation i JOIN iam_tenant t USING(tenant_id)
                WHERE t.tenant_code='journey' AND i.status='PENDING'
                  AND NOT EXISTS (SELECT FROM iam_account a WHERE a.phone=i.phone)
                """, Integer.class)).isEqualTo(4);
    }

    @Test
    void adminBffToPortalLogout() throws Exception {
        platformAccount("PLATFORM_ADMIN");
        browser("bff-platform", "platform");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND revoke_reason='LOGOUT'",
                Integer.class, account)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NOT NULL",
                Integer.class, account)).isOne();
    }

    @Test
    void tenantBffLogoutAll() throws Exception {
        var tenant = tenantAdmin();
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
        platformAccount("PLATFORM_ADMIN");
        browser("platform", "platform");
    }

    @Test
    void forcedChange() throws Exception {
        tenantAdmin();
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", account);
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
    void singleTenantAdminEntersDirectlyAndReusesSso() throws Exception {
        var selected = tenantAdmin();
        jdbc.update("UPDATE iam_tenant SET tenant_name='南区' WHERE tenant_id=?", selected);
        browser("single-tenant", "tenant");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_recent_tenant WHERE account_id=?", Integer.class, account)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account)).isOne();
        assertThat(jdbc.queryForList("SELECT attributes::jsonb->>'tenant_id' FROM oauth2_authorization WHERE principal_name=?",
                String.class, username)).containsExactly(selected.toString(), selected.toString());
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

    @Test
    void adminWorkspace() throws Exception {
        var tenant = tenantAdmin();
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        jdbc.update("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','总部')",tenant);
        var employee = jdbc.queryForObject("""
                INSERT INTO iam_account(display_name,phone,password_hash,account_type)
                VALUES ('授权专测',?,'test','PERSONAL') RETURNING account_id
                """, UUID.class,phone);
        var member = jdbc.queryForObject("""
                INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role,joined_at)
                VALUES (?,?,'MEMBER',now()) RETURNING id
                """,UUID.class,employee,tenant);
        browser("admin-workspace","tenant");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_member_grant
                WHERE tenant_id=? AND membership_id=? AND product_id=? AND revoked_at IS NOT NULL
                """,Integer.class,tenant,member,IAM)).isOne();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_access_role r JOIN iam_role_permission p
                  ON p.tenant_id=r.tenant_id AND p.role_id=r.id
                WHERE r.tenant_id=? AND r.name='组织受托人' AND p.product_id=? AND p.permission_code='org.read'
                """, Integer.class,tenant,IAM)).isOne();
    }

    @Test
    void delegateWorkspace() throws Exception {
        var tenant = tenant("MEMBER",0);
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        jdbc.update("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?,'HQ','总部')",tenant);
        UUID member = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE tenant_id=?",UUID.class,tenant);
        jdbc.update("INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)",tenant,member,IAM);
        var roles = new java.util.ArrayList<UUID>();
        for (String type : java.util.List.of("SELF","TENANT")) {
            var role = jdbc.queryForObject("INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,?,'CUSTOM') RETURNING id",
                    UUID.class,tenant,type+roles.size());
            roles.add(role);
            jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,?::iam_range_kind)",
                    tenant,role,IAM,type);
            for (String code : java.util.List.of("org.read","role.read","member.read"))
                jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,?)",tenant,role,IAM,code);
            jdbc.update("INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?)",
                    tenant,member,role,IAM);
        }
        browser("delegate-workspace","business");
    }
}
