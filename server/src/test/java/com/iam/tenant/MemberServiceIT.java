package com.iam.tenant;

import java.util.List;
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
import com.iam.token.AuthStateService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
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
        var third = admin("jointhird");
        var legacy = members.add(third, third.tenantId(), "13710002222", null);
        assertThat(legacy.created()).isFalse();
        assertThat(legacy.initialPassword()).isNull();
        assertThat(jdbc.queryForObject("SELECT password_hash IS NULL FROM iam_account WHERE account_id=?",
                Boolean.class, id)).isTrue();
    }

    @Test
    void secondTenantPreservesOriginalAccountMembershipAndWechatBindings() {
        var first = admin("existingone");
        var second = admin("existingtwo");
        String phone = "13710003333";
        var original = members.add(first, first.tenantId(), phone, "本地名称");
        UUID id = original.member().accountId();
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
        assertThat(encoder.matches(original.initialPassword(), (String) before.get("password_hash"))).isTrue();
        assertThat(jdbc.queryForMap(memberSql, id, second.tenantId()))
                .containsEntry("iam_role", "MEMBER").containsEntry("member_name", null);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", id);
        assertThatThrownBy(() -> transaction.execute(tx -> accounts.personalForMembership(phone)))
                .hasMessage("ACCESS_DENIED");
        assertThat(jdbc.queryForMap(accountSql, id)).containsEntry("status", "DISABLED")
                .containsEntry("account_token_version", 7L);
    }

    @Test
    void concurrentTenantsShareOnlyAccount() throws Exception {
        var first = admin("first");
        var second = admin("second");
        var future = CompletableFuture.supplyAsync(() ->
                members.add(first, first.tenantId(), " +86 138 0000 1111 ", "甲"));
        var b = members.add(second, second.tenantId(), "13800001111", null);
        var a = future.get(15, TimeUnit.SECONDS);
        assertThat(a.member().accountId()).isEqualTo(b.member().accountId());
        assertThat(a.member().displayName()).isEqualTo("甲");
        assertThat(b.member().displayName()).isEqualTo("138****1111");
        assertThat(a.created()).isNotEqualTo(b.created());
        for (var added : List.of(a, b)) {
            assertThat(added.member().phoneMasked()).isEqualTo("138****1111");
            assertThat(added.member().memberStatus()).isEqualTo("ACTIVE");
            assertThat(added.member().iamRole()).isEqualTo("MEMBER");
            if (added.created()) {
                AccountPasswordPolicy.PERSONAL.validate(added.initialPassword());
                assertThat(added.toString()).doesNotContain(added.initialPassword());
                String hash = jdbc.queryForObject("""
                        SELECT password_hash FROM iam_account WHERE account_id=? AND username IS NULL
                        AND account_type='PERSONAL' AND status='ACTIVE' AND NOT must_change_password
                        AND account_token_version=1 AND display_name='138****1111'
                        """, String.class, added.member().accountId());
                assertThat(encoder.matches(added.initialPassword(), hash)).isTrue();
            } else {
                assertThat(added.initialPassword()).isNull();
            }
        }
    }

    @Test
    void restoresOriginalRowWithoutRestoringAdminOrChangingCredentials() {
        var actor = admin("restore");
        UUID tenant = actor.tenantId();
        String phone = "13800002222";
        var added = members.add(actor, tenant, phone, "原名");
        UUID id = added.member().accountId();
        assertThatThrownBy(() -> members.add(actor, tenant, phone, null)).hasMessage("RESOURCE_CONFLICT");
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE account_id=?", id);
        assertThatThrownBy(() -> members.add(actor, tenant, phone, null)).hasMessage("RESOURCE_CONFLICT");
        UUID row = jdbc.queryForObject("""
                UPDATE iam_account_tenant SET status='REMOVED', removed_at=now(), iam_role='TENANT_ADMIN',
                membership_version=3 WHERE account_id=? RETURNING id
                """, UUID.class, id);
        jdbc.update("""
                UPDATE iam_account SET display_name='全局名', status='DISABLED', must_change_password=true,
                password_hash='unchanged' WHERE account_id=?
                """, id);
        var restored = members.add(actor, tenant, phone, null);
        assertThat(restored.created()).isFalse();
        assertThat(restored.initialPassword()).isNull();
        assertThat(restored.member().joinedAt()).isEqualTo(added.member().joinedAt());
        assertThat(restored.member().displayName()).isEqualTo("全局名");
        assertThat(restored.publication()).isEqualTo(AuthStateService.Result.PUBLISHED);
        assertThat(jdbc.queryForObject("""
                SELECT m.status='ACTIVE' AND removed_at IS NULL AND membership_version=4 AND iam_role='MEMBER'
                AND a.status='DISABLED' AND must_change_password AND password_hash='unchanged'
                FROM iam_account_tenant m JOIN iam_account a USING(account_id) WHERE m.id=? AND account_id=?
                """, Boolean.class, row, id)).isTrue();
        assertPublished(id, tenant);
    }

    private void assertPublished(UUID id, UUID tenant) {
        var key = new AuthStateKey("iam:membership:" + id + ":" + tenant);
        assertThat(redis.opsForValue().get(key.value())).isEqualTo(key.readSnapshot(jdbc));
    }

    @Test
    void rejectsInvalidOrUnauthorizedAdditionWithoutOrphanAccount() {
        var actor = admin("denymember");
        UUID tenant = actor.tenantId();
        String phone = "13800003333";
        assertThatThrownBy(() -> members.add(actor, UUID.randomUUID(), phone, null)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.add(actor, tenant, phone, "　")).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> members.add(actor, tenant, "bad", null)).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> transaction.executeWithoutResult(s -> members.add(actor, tenant, phone, null)))
                .isInstanceOf(IllegalStateException.class);
        jdbc.update("UPDATE iam_account SET must_change_password=true WHERE account_id=?", actor.accountId());
        assertThatThrownBy(() -> members.add(actor, tenant, phone, null)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE phone=?", Integer.class, phone))
                .isZero();
    }

    @Test
    void rollsBackPersonalWhenMembershipInsertFails() {
        var actor = admin("atomicadd");
        jdbc.execute("ALTER TABLE iam_account_tenant ADD CONSTRAINT reject_member CHECK (false) NOT VALID");
        try {
            assertThatThrownBy(() -> members.add(actor, actor.tenantId(), "13800004444", null))
                    .isInstanceOf(DataIntegrityViolationException.class);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE phone='13800004444'",
                    Integer.class)).isZero();
        } finally {
            jdbc.execute("ALTER TABLE iam_account_tenant DROP CONSTRAINT reject_member");
        }
    }

    @Test
    void patchAndRejoinInvalidateOnlyLocalMembership() {
        var actor = admin("local");
        var other = admin("remote");
        UUID tenant = actor.tenantId();
        String phone = "13900001111";
        UUID id = members.add(actor, tenant, phone, "甲").member().accountId();
        members.add(other, other.tenantId(), phone, "乙");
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
        assertThat(members.add(actor, tenant, phone, null).initialPassword()).isNull();
        assertThat(version(tenant, id)).isEqualTo(5);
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
        UUID person = members.add(actor, tenant, "13900002222", null).member().accountId();
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN' WHERE account_id=?", person);
        assertThatThrownBy(() -> members.update(actor, tenant, id, disable)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.remove(new Actor(person, tenant), tenant, id))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.remove(actor, tenant, id)).hasMessage("RESOURCE_CONFLICT");
        var other = admin("outside");
        assertThatThrownBy(() -> members.update(other, tenant, person, disable)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.remove(other, other.tenantId(), person)).hasMessage("NOT_FOUND");
        assertThatThrownBy(() -> members.add(new Actor(id, other.tenantId()), other.tenantId(), "13900003333", null))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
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
        UUID person = members.add(actor, tenant, "13900006666", "原名").member().accountId();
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
