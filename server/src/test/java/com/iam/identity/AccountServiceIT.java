package com.iam.identity;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import com.iam.common.BusinessException;
import com.iam.identity.AccountAccessService.Operator;
import com.iam.identity.AccountAccessService.PlatformRole;
import com.iam.identity.AccountAccessService.Status;
import com.iam.support.ContainerIntegrationTest;
import com.iam.support.PlatformSessions;
import com.iam.token.OutboxOperations;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AccountServiceIT extends ContainerIntegrationTest {
    @Autowired OutboxOperations outbox;
    @Autowired AccountService accounts;
    @Autowired AccountAccessService access;
    @Autowired AccountPasswordEncoder encoder;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;

    @Test
    void createSearchAndRenameWithoutExposingCredentials() {
        var actor = PlatformSessions.bootstrap(jdbc);
        var created = accounts.createPersonal(actor, " +86 138 1234 5678 ", null);
        var account = created.account();
        UUID id = account.accountId();
        assertThat(created.toString()).doesNotContain(created.initialPassword());
        assertThat(account.phoneMasked()).isEqualTo("138****5678");
        assertThat(account.displayName()).isEqualTo(account.phoneMasked());
        assertThat(account.mustChangePassword()).isFalse();
        assertThat(account.status()).isEqualTo("ACTIVE");
        assertThat(account.accountType()).isEqualTo("PERSONAL");
        assertThatThrownBy(() -> accounts.createPersonal(actor, "13812345678", "重复"))
                .isInstanceOf(BusinessException.class).hasMessage("RESOURCE_CONFLICT");
        String hash = jdbc.queryForObject("SELECT password_hash FROM iam_account WHERE account_id=?", String.class, id);
        assertThat(encoder.matches(created.initialPassword(), hash)).isTrue();
        assertThat(accounts.list(1, 20, "13812345678").items()).containsExactly(account);
        accounts.rename(actor, id, "百分比%测试");
        assertThat(accounts.list(1, 1, "%").items()).containsExactly(accounts.get(id));
        assertThat(accounts.list(2, 1, "%").total()).isOne();
        assertThat(accounts.list(2, 1, "%").items()).isEmpty();
        assertThatThrownBy(() -> accounts.rename(actor, id, "　 ")).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> accounts.list(1, 101, null)).hasMessage("INVALID_REQUEST");
    }

    @Test
    void unbindChecksOwnerAndReturnsOnlySummary() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = accounts.createPersonal(actor, "13800000001", "甲").account().accountId();
        UUID binding = jdbc.queryForObject("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid,unionid)
                VALUES (?, 'WECHAT_MINI', 'wx-test', 'private-open', 'private-union') RETURNING id
                """, UUID.class, id);
        assertThatThrownBy(() -> accounts.unbind(actor, UUID.randomUUID(), binding)).hasMessage("NOT_FOUND");
        var summary = accounts.identities(id).getFirst();
        assertThat(summary.id()).isEqualTo(binding);
        assertThat(summary.appId()).isEqualTo("wx-test");
        assertThat(summary.toString()).doesNotContain("private");
        accounts.unbind(actor, id, binding);
        assertThat(accounts.identities(id)).isEmpty();
        assertThat(accounts.get(id)).isNotNull();
    }

    @Test
    void roleAndStatusChangesHaveDifferentRevocationScopes() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = accounts.createPersonal(actor, "13800000002", "乙").account().accountId();
        UUID tenant = tenant(id);
        UUID admin = session(id, null);
        UUID business = session(id, tenant);
        jdbc.update("""
                INSERT INTO iam_sso_session(session_hash,account_id,account_token_version,idle_expires_at,absolute_expires_at)
                VALUES (repeat('a',64),?,1,now()+interval '1 hour',now()+interval '2 hours')
                """, id);
        var self = new Operator(id, admin, version(id));
        assertThatThrownBy(() -> access.setPlatformRole(self, id, PlatformRole.PLATFORM_ADMIN))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(access.setPlatformRole(actor, id, PlatformRole.PLATFORM_ADMIN))
                .isEqualTo(AccountStatePublisher.Result.PUBLISHED);
        assertThat(accounts.get(id).platformRole()).isEqualTo("PLATFORM_ADMIN");
        assertThat(accounts.get(id).mustChangePassword()).isFalse();
        assertRevoked(admin);
        assertThat(activeSso(id)).isTrue();
        assertThat(jdbc.queryForObject("SELECT status FROM iam_refresh_session WHERE session_id=?",
                String.class, business)).isEqualTo("ACTIVE");
        access.setPlatformRole(actor, id, PlatformRole.PLATFORM_ADMIN);
        assertThat(version(id)).isEqualTo(2);
        UUID another = session(id, null);
        access.setPlatformRole(actor, id, null);
        assertRevoked(another);
        assertThat(accounts.get(id).platformRole()).isNull();
        assertThat(version(id)).isEqualTo(3);
        access.setStatus(actor, id, Status.DISABLED);
        assertThat(activeSso(id)).isFalse();
        assertRevoked(business);
        assertThat(redis.opsForValue().get("iam:account:ver:" + id)).contains("DISABLED");
        assertThat(version(id)).isEqualTo(4);
        access.setStatus(actor, id, Status.DISABLED);
        assertThat(version(id)).isEqualTo(4);
        access.setStatus(actor, id, Status.ACTIVE);
        assertThat(version(id)).isEqualTo(4);
        assertThat(accounts.get(id).status()).isEqualTo("ACTIVE");
        assertRevoked(business);
    }

    @Test
    void enableAtVersionLimitPublishesWithoutIncrement() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = accounts.createPersonal(actor, "13800000007", "版本").account().accountId();
        jdbc.update("UPDATE iam_account SET account_token_version=9007199254740990 WHERE account_id=?", id);
        access.setStatus(actor, id, Status.DISABLED);
        assertThat(access.setStatus(actor, id, Status.ACTIVE)).isEqualTo(AccountStatePublisher.Result.PUBLISHED);
        assertThat(version(id)).isEqualTo(9_007_199_254_740_991L);
        assertThat(redis.opsForValue().get("iam:account:ver:" + id)).contains("ACTIVE", "9007199254740991");
        assertThatThrownBy(() -> access.setStatus(actor, id, Status.DISABLED)).hasMessage("RESOURCE_CONFLICT");
    }

    @Test
    void bulkRevocationCommitsAllSessionsAndDefersPublication() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = accounts.createPersonal(actor, "13800000008", "多端").account().accountId();
        UUID first = session(id, null);
        UUID second = session(id, null);
        UUID third = session(id, null);
        assertThat(access.setStatus(actor, id, Status.DISABLED))
                .isEqualTo(AccountStatePublisher.Result.COMMITTED_PENDING_PUBLICATION);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND status='REVOKED'
                """, Integer.class, id)).isEqualTo(3);
        assertThat(jdbc.update("""
                UPDATE iam_auth_state_outbox SET next_retry_at=now() WHERE state_key IN (?,?,?)
                """, "iam:session:state:" + first, "iam:session:state:" + second,
                "iam:session:state:" + third)).isEqualTo(3);
        outbox.retryDue();
        assertRevoked(first);
        assertRevoked(second);
        assertRevoked(third);
    }

    @Test
    void cannotDisableLastAdminOrGuardMissingAccount() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = accounts.createPersonal(actor, "13800000003", "丙").account().accountId();
        UUID tenant = tenant(id);
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN' WHERE tenant_id=?", tenant);
        assertThatThrownBy(() -> access.setStatus(actor, id, Status.DISABLED)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> access.setStatus(actor, UUID.randomUUID(), Status.DISABLED)).hasMessage("NOT_FOUND");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
        assertThat(version(id)).isOne();
    }

    @Test
    void concurrentDisablesKeepOneTenantAdmin() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID first = accounts.createPersonal(actor, "13800000004", "甲").account().accountId();
        UUID second = accounts.createPersonal(actor, "13800000005", "乙").account().accountId();
        UUID tenant = tenant(first);
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN' WHERE tenant_id=?", tenant);
        jdbc.update("""
                INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN')
                """, second, tenant);
        // 使用不同的操作者，避免操作者行锁提前串行化两个停用事务。
        var other = platformOperator("13900000008");
        var left = CompletableFuture.supplyAsync(() -> tryDisable(actor, first));
        var right = CompletableFuture.supplyAsync(() -> tryDisable(other, second));
        assertThat(left.join()).isNotEqualTo(right.join());
        assertThat(accounts.get(first).status()).isNotEqualTo(accounts.get(second).status());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
    }

    private boolean tryDisable(Operator actor, UUID id) {
        try {
            access.setStatus(actor, id, Status.DISABLED);
            return true;
        } catch (BusinessException ex) {
            assertThat(ex).hasMessage("RESOURCE_CONFLICT");
            return false;
        }
    }

    @Test
    void superAdminIsExcludedFromAccountManagement() {
        var actor = PlatformSessions.bootstrap(jdbc);
        assertThatThrownBy(() -> access.setPlatformRole(actor, actor.accountId(), null))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.setStatus(actor, actor.accountId(), Status.DISABLED))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(PlatformRole.values()).containsExactlyInAnyOrder(
                PlatformRole.PLATFORM_ADMIN, PlatformRole.PLATFORM_AUDITOR);
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_account(phone, display_name, password_hash, account_type, platform_role)
                VALUES ('13800000009', '受保护', 'test', 'PERSONAL', 'PLATFORM_SUPER_ADMIN')
                RETURNING account_id
                """, UUID.class);
        UUID binding = jdbc.queryForObject("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?, 'WECHAT_MINI', 'wx-test', 'protected-open') RETURNING id
                """, UUID.class, id);
        assertThatThrownBy(() -> accounts.get(actor.accountId())).hasMessage("NOT_FOUND");
        assertThatThrownBy(() -> accounts.get(id)).hasMessage("NOT_FOUND");
        assertThat(accounts.list(1, 20, "platform_admin").total()).isZero();
        assertThat(accounts.list(1, 20, "受保护").total()).isZero();
        assertThat(accounts.list(1, 20, "13800000009").items()).isEmpty();
        assertThat(accounts.list(1, 20, "0009").total()).isZero();
        assertThat(accounts.identities(id)).isEmpty();
        long before = version(id);
        assertThatThrownBy(() -> accounts.rename(actor, id, "替换")).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> accounts.unbind(actor, id, binding)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.setPlatformRole(actor, id, PlatformRole.PLATFORM_ADMIN))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.setPlatformRole(actor, id, null)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.setStatus(actor, id, Status.DISABLED)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(jdbc.queryForMap("SELECT display_name, platform_role, status FROM iam_account WHERE account_id=?", id))
                .containsEntry("display_name", "受保护")
                .containsEntry("platform_role", "PLATFORM_SUPER_ADMIN")
                .containsEntry("status", "ACTIVE");
        assertThat(jdbc.queryForObject("SELECT id FROM iam_external_identity WHERE account_id=?", UUID.class, id))
                .isEqualTo(binding);
        assertThat(version(id)).isEqualTo(before);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
    }

    @Test
    void guardedSuperAdminCannotGrantRoles() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = accounts.createPersonal(actor, "13800000006", "丁").account().accountId();
        String key = "iam:account:ver:" + actor.accountId();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())", key);
        try {
            assertThatThrownBy(() -> access.setPlatformRole(actor, id, PlatformRole.PLATFORM_ADMIN))
                    .hasMessage("FORBIDDEN_ADMIN_SCOPE");
            assertThat(accounts.get(id).platformRole()).isNull();
            assertThat(version(id)).isOne();
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?", key);
        }
    }

    @Test
    void tenantAdminCannotReceivePlatformRole() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_account(username,account_type,display_name,password_hash)
                VALUES ('demo_admin','TENANT_ADMIN','demo','test') RETURNING account_id
                """, UUID.class);
        assertThatThrownBy(() -> access.setPlatformRole(actor, id, PlatformRole.PLATFORM_AUDITOR))
                .hasMessage("RESOURCE_CONFLICT");
        assertThat(version(id)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
    }

    @Test
    void resetMemberReplacesPasswordRevokesAllSessionsAndKeepsWechat() {
        var actor = platformOperator("13900000001");
        var created = accounts.createPersonal(actor, "13900000002", "普通成员");
        UUID id = created.account().accountId();
        UUID business = session(id, tenant(id));
        UUID admin = session(id, null);
        UUID other = actor.sessionId();
        jdbc.update("""
                INSERT INTO iam_sso_session(session_hash,account_id,account_token_version,idle_expires_at,absolute_expires_at)
                VALUES (repeat('b',64),?,1,now()+interval '1 hour',now()+interval '2 hours')
                """, id);
        jdbc.update("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?, 'WECHAT_MINI', 'wx-reset', 'reset-open')
                """, id);
        var reset = access.resetPassword(actor, id);
        assertThat(reset.publication()).isEqualTo(AccountStatePublisher.Result.COMMITTED_PENDING_PUBLICATION);
        assertThat(reset.mustChangePassword()).isFalse();
        assertThat(reset.toString()).doesNotContain(reset.initialPassword());
        assertThat(accounts.get(id).mustChangePassword()).isFalse();
        assertThat(accounts.identities(id)).hasSize(1);
        assertThat(version(id)).isEqualTo(2);
        String hash = jdbc.queryForObject("SELECT password_hash FROM iam_account WHERE account_id=?", String.class, id);
        assertThat(encoder.matches(reset.initialPassword(), hash)).isTrue();
        assertThat(encoder.matches(created.initialPassword(), hash)).isFalse();
        assertThat(activeSso(id)).isFalse();
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_refresh_session WHERE account_id=? AND status='REVOKED'
                AND revoke_reason='PASSWORD_RESET'
                """, Integer.class, id)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT status FROM iam_refresh_session WHERE session_id=?",
                String.class, other)).isEqualTo("ACTIVE");
        outbox.retry("iam:session:state:" + business);
        outbox.retry("iam:session:state:" + admin);
        assertRevoked(business);
        assertRevoked(admin);
    }

    @Test
    void resetUsesCurrentTenantRoleAndGeneratesFreshCredentials() {
        var actor = platformOperator("13900000003");
        UUID id = accounts.createPersonal(actor, "13900000004", "兼任管理员").account().accountId();
        tenant(id);
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN' WHERE account_id=?", id);
        UUID sid = session(id, null);
        var first = access.resetPassword(actor, id);
        assertThat(first.mustChangePassword()).isTrue();
        assertThat(accounts.get(id).mustChangePassword()).isTrue();
        assertRevoked(sid);
        jdbc.update("UPDATE iam_account_tenant SET status='REMOVED', removed_at=now() WHERE account_id=?", id);
        var second = access.resetPassword(actor, id);
        assertThat(second.mustChangePassword()).isFalse();
        assertThat(second.initialPassword()).isNotEqualTo(first.initialPassword());
        assertThat(version(id)).isEqualTo(3);
    }

    @Test
    void resetRequiresPasswordChangeForDedicatedAndPlatformAdmins() {
        var actor = PlatformSessions.bootstrap(jdbc);
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_account(username,account_type,display_name,password_hash)
                VALUES ('reset_admin','TENANT_ADMIN','reset','test') RETURNING account_id
                """, UUID.class);
        var reset = access.resetPassword(actor, id);
        AccountPasswordPolicy.TENANT_ADMIN.validate(reset.initialPassword());
        assertThat(reset.mustChangePassword()).isTrue();
        UUID platform = insertPlatformAdmin("13900000005");
        assertThat(access.resetPassword(actor, platform).mustChangePassword()).isTrue();
        // 使用重置后的新版本会话，确保拒绝原因是必须改密。
        var afterReset = PlatformSessions.open(jdbc, platform);
        assertThatThrownBy(() -> access.resetPassword(afterReset, id)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
    }

    @Test
    void resetRejectsUnauthorizedAndProtectedTargetsBeforeGuard() {
        var actor = platformOperator("13900000006");
        UUID id = accounts.createPersonal(actor, "13900000007", "成员").account().accountId();
        UUID root = jdbc.queryForObject("SELECT account_id FROM iam_account WHERE account_type='PLATFORM'", UUID.class);
        assertThatThrownBy(() -> access.resetPassword(actor, root)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.resetPassword(actor, actor.accountId())).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        var member = PlatformSessions.open(jdbc, id);
        assertThatThrownBy(() -> access.resetPassword(member, actor.accountId())).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        jdbc.update("UPDATE iam_account SET platform_role='PLATFORM_AUDITOR' WHERE account_id=?", id);
        assertThatThrownBy(() -> access.resetPassword(member, actor.accountId())).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.resetPassword(actor, UUID.randomUUID())).hasMessage("NOT_FOUND");
        jdbc.update("UPDATE iam_account SET account_token_version=9007199254740991 WHERE account_id=?", id);
        assertThatThrownBy(() -> access.resetPassword(actor, id)).hasMessage("RESOURCE_CONFLICT");
        assertThat(version(actor.accountId())).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
    }

    @Test
    void platformAdminCannotChangeOwnStatus() {
        var actor = platformOperator("13900000010");
        UUID id = actor.accountId();
        assertThatThrownBy(() -> access.setStatus(actor, id, Status.ACTIVE)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> access.setStatus(actor, id, Status.DISABLED)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(accounts.get(id).status()).isEqualTo("ACTIVE");
        assertThat(version(id)).isOne();
        assertThat(jdbc.queryForObject("SELECT status FROM iam_refresh_session WHERE session_id=?",
                String.class, actor.sessionId())).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard", Long.class)).isZero();
    }

    private Operator platformOperator(String phone) {
        UUID id = insertPlatformAdmin(phone);
        return new Operator(id, session(id, null), version(id));
    }

    private UUID insertPlatformAdmin(String phone) {
        return jdbc.queryForObject("""
                INSERT INTO iam_account(phone,display_name,password_hash,account_type,platform_role)
                VALUES (?, '平台管理员', 'test', 'PERSONAL', 'PLATFORM_ADMIN') RETURNING account_id
                """, UUID.class, phone);
    }

    private UUID tenant(UUID id) {
        UUID tenant = jdbc.queryForObject("""
                INSERT INTO iam_tenant(tenant_code, tenant_name)
                VALUES ('a'||left(gen_random_uuid()::text,8),'test') RETURNING tenant_id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", id, tenant);
        return tenant;
    }

    private UUID session(UUID id, UUID tenant) {
        boolean admin = tenant == null;
        if (!admin) {
            jdbc.update("""
                    INSERT INTO oauth2_registered_client(id,client_id,client_name,client_authentication_methods,
                        authorization_grant_types,scopes,client_settings,token_settings)
                    VALUES ('app','app','app','none','authorization_code','openid','{}','{}') ON CONFLICT DO NOTHING
                    """);
        }
        UUID sid = UUID.randomUUID();
        Integer scopeVersion = admin ? null : 1;
        jdbc.update("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,client_id,client_type,audience,
                    account_token_version,tenant_version,membership_version,entitlement_version,
                    idle_expires_at,absolute_expires_at)
                VALUES (?,?,?,?,'WEB',?,?,?,?,?,now()+interval '1 hour',now()+interval '2 hours')
                """, sid, id, tenant, admin ? "iam-admin-web" : "app", admin ? "IAM_ADMIN" : "FORM",
                version(id), scopeVersion, scopeVersion, scopeVersion);
        jdbc.update("""
                INSERT INTO iam_refresh_token(token_hash,session_id,issued_at,expires_at)
                VALUES (?,?,now(),now()+interval '1 hour')
                """, sid.toString().replace("-", "").repeat(2), sid);
        return sid;
    }

    private void assertRevoked(UUID sid) {
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("REVOKED");
        assertThat(jdbc.queryForObject("SELECT revoked_at IS NOT NULL FROM iam_refresh_token WHERE session_id=?",
                Boolean.class, sid)).isTrue();
    }

    private boolean activeSso(UUID id) {
        return jdbc.queryForObject("SELECT revoked_at IS NULL FROM iam_sso_session WHERE account_id=?", Boolean.class, id);
    }

    private long version(UUID id) {
        return jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?", Long.class, id);
    }
}
