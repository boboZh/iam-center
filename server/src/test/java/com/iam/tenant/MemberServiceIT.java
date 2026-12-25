package com.iam.tenant;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import com.iam.common.BusinessException;
import com.iam.identity.AccountAccessService;
import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import com.iam.identity.AccountService;
import com.iam.infrastructure.AuthStateKey;
import com.iam.support.ContainerIntegrationTest;
import com.iam.support.PlatformSessions;
import com.iam.tenant.MemberService.Actor;
import com.iam.tenant.MemberService.Patch;
import com.iam.tenant.MemberService.Status;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MemberServiceIT extends ContainerIntegrationTest {
    @Autowired MemberService members;
    @Autowired AccountService accounts;
    @Autowired TenantService tenants;
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired AccountPasswordEncoder encoder;
    @Autowired TransactionTemplate transaction;

    private Actor admin(String code) {
        UUID platform = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        var created = tenants.create(platform, code, code);
        jdbc.update("UPDATE iam_account SET must_change_password=false WHERE account_id=?", created.accountId());
        return new Actor(created.accountId(), created.tenant().tenantId());
    }

    @Test
    void newPersonalHasNoCredentialAndRollsBackWithMembership() {
        String phone = "13710001111";
        assertThatThrownBy(() -> accounts.personalForMembership(phone))
                .isInstanceOf(org.springframework.transaction.IllegalTransactionStateException.class);
        var actor = admin("rollbacknew");
        transaction.executeWithoutResult(tx -> {
            var person = accounts.personalForMembership(" +86 137 1000 1111 ");
            assertThat(person.displayName()).isEqualTo("137****1111");
            assertThat(jdbc.queryForObject("""
                    SELECT username IS NULL AND password_hash IS NULL AND NOT must_change_password
                        AND account_type='PERSONAL' AND status='ACTIVE' AND account_token_version=1
                    FROM iam_account WHERE account_id=? AND phone=?
                    """, Boolean.class, person.accountId(), phone)).isTrue();
            jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)",
                    person.accountId(), actor.tenantId());
            tx.setRollbackOnly();
        });
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone=?", phone)).isEmpty();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account_tenant WHERE tenant_id=?",
                Integer.class, actor.tenantId())).isOne();
    }

    private UUID join(UUID tenant, String phone) {
        return transaction.execute(tx -> {
            var person = accounts.personalForMembership(phone);
            jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", person.accountId(), tenant);
            return person.accountId();
        });
    }

    @Test
    void concurrentPasswordlessJoinsShareOnlyOneAccount() throws Exception {
        UUID first = admin("joinfirst").tenantId();
        UUID second = admin("joinsecond").tenantId();
        var future = CompletableFuture.supplyAsync(() -> join(first, "+86 137 1000 2222"));
        var id = join(second, "13710002222");
        assertThat(future.get(15, TimeUnit.SECONDS)).isEqualTo(id);
        assertThat(jdbc.queryForList("""
                SELECT tenant_id FROM iam_account JOIN iam_account_tenant USING(account_id)
                WHERE account_id=? AND password_hash IS NULL AND NOT must_change_password AND iam_role='MEMBER'
                    AND account_token_version=1 AND membership_version=1
                """, UUID.class, id)).containsExactlyInAnyOrder(first, second);
        assertThat(join(admin("jointhird").tenantId(), "13710002222")).isEqualTo(id);
        assertThat(jdbc.queryForObject("SELECT password_hash IS NULL FROM iam_account WHERE account_id=?",
                Boolean.class, id)).isTrue();
    }

    @Test
    void secondTenantPreservesOriginalAccountMembershipAndWechatBindings() {
        var first = admin("existingone");
        var second = admin("existingtwo");
        String phone = "13710003333";
        UUID id = join(first.tenantId(), phone);
        String hash = encoder.encode(AccountPasswordPolicy.PERSONAL, "OldPass123");
        jdbc.update("UPDATE iam_account SET password_hash=? WHERE account_id=?", hash, id);
        members.update(first, first.tenantId(), id, new Patch(true, "本地名称", null));
        jdbc.update("UPDATE iam_account SET display_name='原全局名',account_token_version=7 WHERE account_id=?", id);
        jdbc.update("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI','wx-one','one'),(?,'WECHAT_MINI','wx-two','two')
                """, id, id);
        String accountSql = "SELECT * FROM iam_account WHERE account_id=?";
        String bindingSql = "SELECT * FROM iam_external_identity WHERE account_id=? ORDER BY app_id";
        String memberSql = "SELECT * FROM iam_account_tenant WHERE account_id=? AND tenant_id=?";
        var before = jdbc.queryForMap(accountSql, id);
        var bindings = jdbc.queryForList(bindingSql, id);
        var membership = jdbc.queryForMap(memberSql, id, first.tenantId());
        assertThat(join(second.tenantId(), "+86 " + phone)).isEqualTo(id);
        assertThat(jdbc.queryForMap(accountSql, id)).isEqualTo(before);
        assertThat(jdbc.queryForList(bindingSql, id)).hasSize(2).isEqualTo(bindings);
        assertThat(jdbc.queryForMap(memberSql, id, first.tenantId())).isEqualTo(membership);
        assertThat(encoder.matches("OldPass123", (String) before.get("password_hash"))).isTrue();
        assertThat(jdbc.queryForMap(memberSql, id, second.tenantId()))
                .containsEntry("iam_role", "MEMBER").containsEntry("member_name", null);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", id);
        assertThatThrownBy(() -> transaction.execute(tx -> accounts.personalForMembership(phone)))
                .hasMessage("ACCESS_DENIED");
        assertThat(jdbc.queryForMap(accountSql, id)).containsEntry("status", "DISABLED")
                .containsEntry("account_token_version", 7L);
    }

    private void assertPublished(UUID id, UUID tenant) {
        var key = new AuthStateKey("iam:membership:" + id + ":" + tenant);
        assertThat(redis.opsForValue().get(key.value())).isEqualTo(key.readSnapshot(jdbc));
    }

    @Test
    void patchAndRemoveInvalidateOnlyLocalMembership() {
        var actor = admin("local");
        var other = admin("remote");
        UUID tenant = actor.tenantId();
        String phone = "13900001111";
        UUID id = join(tenant, phone);
        assertThat(join(other.tenantId(), phone)).isEqualTo(id);
        members.update(actor, tenant, id, new Patch(true, "甲", null));
        members.update(other, other.tenantId(), id, new Patch(true, "乙", null));
        var otherKey = new AuthStateKey("iam:membership:" + id + ":" + other.tenantId());
        redis.opsForValue().set(otherKey.value(), otherKey.readSnapshot(jdbc));
        assertThat(members.update(actor, tenant, id, new Patch(true, null, null))).isEmpty();
        assertThat(jdbc.queryForObject("""
                SELECT coalesce(member_name, display_name) FROM iam_account_tenant JOIN iam_account USING(account_id)
                WHERE account_id=? AND tenant_id=? AND membership_version=1
                """, String.class, id, tenant)).isEqualTo("139****1111");
        var patch = new Patch(true, "新名", Status.DISABLED);
        members.update(actor, tenant, id, patch);
        members.update(actor, tenant, id, patch);
        assertThat(jdbc.queryForObject("""
                SELECT member_name='新名' AND status='DISABLED' AND iam_role='MEMBER' AND membership_version=2
                FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Boolean.class, tenant, id)).isTrue();
        assertPublished(id, tenant);
        members.update(actor, tenant, id, new Patch(false, null, Status.ACTIVE));
        assertThat(version(tenant, id)).isEqualTo(3);
        members.remove(actor, tenant, id);
        assertPublished(id, tenant);
        assertThat(jdbc.queryForObject("""
                SELECT status='REMOVED' AND removed_at IS NOT NULL AND member_name='新名' AND membership_version=4
                FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Boolean.class, tenant, id)).isTrue();
        assertThatThrownBy(() -> members.update(actor, tenant, id, patch)).hasMessage("NOT_FOUND");
        assertThatThrownBy(() -> members.update(actor, tenant, id, new Patch(false, null, Status.ACTIVE)))
                .hasMessage("NOT_FOUND");
        assertThat(version(tenant, id)).isEqualTo(4);
        assertPublished(id, tenant);
        assertPublished(id, other.tenantId());
        assertThat(jdbc.queryForObject("""
                SELECT member_name='乙' AND m.status='ACTIVE' AND membership_version=1 AND account_token_version=1
                FROM iam_account_tenant m JOIN iam_account USING(account_id) WHERE tenant_id=? AND account_id=?
                """, Boolean.class, other.tenantId(), id)).isTrue();
    }

    private long version(UUID tenant, UUID id) {
        return jdbc.queryForObject("""
                SELECT membership_version FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Long.class, tenant, id);
    }

    @Test
    void protectsDedicatedAndLastAdminAndRejectsCrossTenantWrites() {
        var actor = admin("protect");
        UUID tenant = actor.tenantId();
        UUID id = actor.accountId();
        var disable = new Patch(true, "禁止", Status.DISABLED);
        assertThatThrownBy(() -> members.update(actor, tenant, id, disable)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.update(actor, tenant, id, new Patch(false, null, null)))
                .hasMessage("INVALID_REQUEST");
        assertThat(version(tenant, id)).isOne();
        UUID person = join(tenant, "13900002222");
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN' WHERE account_id=?", person);
        assertThatThrownBy(() -> members.update(actor, tenant, id, disable)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.remove(new Actor(person, tenant), tenant, id))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.remove(actor, tenant, id)).hasMessage("RESOURCE_CONFLICT");
        var other = admin("outside");
        assertThatThrownBy(() -> members.update(other, tenant, person, disable)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.remove(other, other.tenantId(), person)).hasMessage("NOT_FOUND");
        assertThat(version(tenant, person)).isOne();
    }

    private UUID secondDedicatedAdmin(UUID tenant) {
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_account(username,display_name,account_type,password_hash)
                VALUES (?, '备用管理员','TENANT_ADMIN','test') RETURNING account_id
                """, UUID.class, "second_" + tenant);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role) VALUES (?,?,'TENANT_ADMIN')", id, tenant);
        return id;
    }

    @Test
    void guardedMembershipCannotServeAsRemainingAdmin(@Autowired AccountAccessService access) {
        var admin = admin("guarded");
        UUID tenant = admin.tenantId();
        UUID person = secondDedicatedAdmin(tenant);
        var other = new Actor(person, tenant);
        var platform = PlatformSessions.bootstrap(jdbc);

        // 模拟保护已提交、业务尚未写入时进程退出。
        String key = "iam:membership:" + admin.accountId() + ":" + tenant;
        UUID operation = UUID.randomUUID();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key, operation_id, existed_before) VALUES (?, ?, true)",
                key, operation);
        try {
            assertThat(disableMembership(other)).isFalse();
            assertThatThrownBy(() -> access.setStatus(platform, person, AccountAccessService.Status.DISABLED))
                    .isInstanceOf(BusinessException.class).hasMessage("RESOURCE_CONFLICT");
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=? AND operation_id=?", key, operation);
        }
        assertThat(disableMembership(other)).isTrue();
    }

    @Test
    void concurrentSelfDisablesLeaveOneAdmin() throws Exception {
        var actor = admin("parallel");
        UUID tenant = actor.tenantId();
        UUID person = secondDedicatedAdmin(tenant);
        var first = CompletableFuture.supplyAsync(() -> disableMembership(actor));
        boolean second = disableMembership(new Actor(person, tenant));
        assertThat(first.get(15, TimeUnit.SECONDS)).isNotEqualTo(second);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account_tenant WHERE tenant_id=? AND status='ACTIVE' AND iam_role='TENANT_ADMIN'
                """, Integer.class, tenant)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key LIKE ?",
                Integer.class, "iam:membership:%:" + tenant)).isZero();
    }

    private boolean disableMembership(Actor actor) {
        try {
            members.update(actor, actor.tenantId(), actor.accountId(), new Patch(false, null, Status.DISABLED));
            return true;
        } catch (BusinessException ex) {
            assertThat(ex).hasMessage("RESOURCE_CONFLICT");
            return false;
        }
    }

    @Test
    void globalDisableAndLocalDisableShareTenantLock(@Autowired AccountAccessService access) throws Exception {
        var actor = admin("globalrace");
        UUID tenant = actor.tenantId();
        UUID person = secondDedicatedAdmin(tenant);
        var platform = PlatformSessions.bootstrap(jdbc);
        var future = CompletableFuture.supplyAsync(() -> disableMembership(actor));
        boolean disabled;
        try {
            access.setStatus(platform, person, AccountAccessService.Status.DISABLED);
            disabled = true;
        } catch (BusinessException ex) {
            assertThat(ex).hasMessage("RESOURCE_CONFLICT");
            disabled = false;
        }
        assertThat(future.get(15, TimeUnit.SECONDS)).isNotEqualTo(disabled);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                WHERE tenant_id=? AND m.status='ACTIVE' AND a.status='ACTIVE' AND iam_role='TENANT_ADMIN'
                """, Integer.class, tenant)).isOne();
    }

    @Test
    void exhaustedVersionRejectsEntirePatchBeforeProtection() {
        var actor = admin("exhausted");
        UUID tenant = actor.tenantId();
        UUID person = join(tenant, "13900006666");
        members.update(actor, tenant, person, new Patch(true, "原名", null));
        jdbc.update("UPDATE iam_account_tenant SET membership_version=9007199254740991 WHERE account_id=?", person);
        var patch = new Patch(true, "新名", Status.DISABLED);
        assertThatThrownBy(() -> members.update(actor, tenant, person, patch)).hasMessage("RESOURCE_CONFLICT");
        assertThat(jdbc.queryForObject("""
                SELECT member_name='原名' AND status='ACTIVE' AND NOT EXISTS
                    (SELECT FROM iam_auth_state_guard WHERE state_key=?)
                FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                """, Boolean.class, "iam:membership:" + person + ":" + tenant, person, tenant)).isTrue();
    }
}
