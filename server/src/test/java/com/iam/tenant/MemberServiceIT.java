package com.iam.tenant;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.audit.MembershipAudit;
import com.iam.common.BusinessException;
import com.iam.identity.AccountAccessService;
import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import com.iam.identity.AccountService;
import com.iam.infrastructure.AuthStateKey;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import com.iam.support.PlatformSessions;
import com.iam.tenant.MemberService.Actor;
import com.iam.tenant.MemberService.Patch;
import com.iam.tenant.MemberService.Status;
import com.iam.token.AuthStateService;
import com.iam.token.RefreshTokenStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import static com.iam.support.Memberships.stateKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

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
        return signedIn(created.accountId(), created.tenant().tenantId());
    }

    private Actor signedIn(UUID account, UUID tenant) {
        UUID sid = jdbc.queryForObject("""
                INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,membership_id,client_id,client_type,
                    audience,account_token_version,tenant_version,membership_version,idle_expires_at,absolute_expires_at)
                SELECT gen_random_uuid(),account_id,tenant_id,id,'iam-admin-web','WEB','IAM_ADMIN',1,1,membership_version,
                    now()+interval '1 hour',now()+interval '2 hours'
                FROM iam_account_tenant WHERE account_id=? AND tenant_id=? RETURNING session_id
                """, UUID.class, account, tenant);
        return new Actor(account, tenant, sid);
    }

    private UUID relation(UUID account, UUID tenant) {
        return jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE account_id=? AND tenant_id=?",
                UUID.class, account, tenant);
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

    @Test
    void verificationAndRemovalDoNotRequireLegacyRoster(@Autowired ApplicationContext context,
                                                        @Autowired InternalMembershipController verification) {
        assertThat(context.getBeansOfType(ProductAdminService.class)).isEmpty();
        assertThat(context.containsBean("subscribedProductController")).isFalse();
        Actor actor = admin("noroster");
        UUID tenant = actor.tenantId();
        UUID member = relation(join(tenant, "13901911009"), tenant);
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('NOROSTER','核验') RETURNING id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,to_timestamp(0))",
                tenant, product);
        transaction.executeWithoutResult(tx -> {
            jdbc.execute("ALTER TABLE iam_product_admin RENAME TO unavailable_product_admin");
            jdbc.execute("ALTER TABLE iam_tenant_subscription RENAME COLUMN roster_version TO unavailable_roster_version");
        });
        try {
            var scope = new MemberReadAccess.Scope(tenant, "NOROSTER");
            var body = "{\"membership_ids\":[\"" + member + "\"]}";
            var result = verification.verify(scope, MediaType.APPLICATION_JSON,
                    new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
            var known = (InternalMembershipController.Known) result.items().getFirst();
            assertThat(known.membership_id()).isEqualTo(member);
            assertThat(known.product_admin()).isFalse();
            assertThat(known.admin_version()).isOne();

            members.remove(actor, tenant, member, 1);
            assertThat(jdbc.queryForObject("SELECT status FROM iam_account_tenant WHERE id=?", String.class, member))
                    .isEqualTo("REMOVED");
            assertThat(jdbc.queryForObject("""
                    SELECT affected_summary->'product_ids' = '[]'::jsonb FROM iam_audit_log
                    WHERE action='MEMBERSHIP_REMOVE' AND tenant_id=? AND membership_id=?
                    """, Boolean.class, tenant, member)).isTrue();
        } finally {
            transaction.executeWithoutResult(tx -> {
                jdbc.execute("ALTER TABLE unavailable_product_admin RENAME TO iam_product_admin");
                jdbc.execute("ALTER TABLE iam_tenant_subscription RENAME COLUMN unavailable_roster_version TO roster_version");
            });
        }
    }

    @Test
    void removalRevokesManagementGrantAndReentryStartsWithoutAuthority() {
        Actor actor = admin("m203remove");
        UUID tenant = actor.tenantId();
        UUID account = join(tenant,"13901911008");
        UUID member = relation(account,tenant);
        UUID iam = com.iam.org.affiliation.GrantScope.IAM;
        UUID role = jdbc.queryForObject("INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,'管理','CUSTOM') RETURNING id",
                UUID.class,tenant);
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,'TENANT')",tenant,role,iam);
        jdbc.update("INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?)",tenant,member,role,iam);
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('REMOVAL','离企审计') RETURNING id
                """, UUID.class);
        jdbc.update("INSERT INTO iam_permission_domain(product_id,business_product_id,catalog_version) VALUES (?,?,1)",
                product, product);
        jdbc.update("INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)", tenant, member, product);
        members.remove(actor,tenant,member,1);
        assertThat(jdbc.queryForObject("SELECT revoked_at IS NOT NULL AND revision=2 FROM iam_member_grant WHERE membership_id=?",
                Boolean.class,member)).isTrue();
        assertThat(jdbc.queryForList("""
                SELECT product_id FROM iam_authz_state WHERE membership_id=? AND authz_version=2 AND reauth_floor>0
                """, UUID.class, member)).containsExactlyInAnyOrder(iam, product);
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary->>'affected_domains'='2' AND jsonb_array_length(affected_summary->'product_ids')=2
                    AND affected_summary->'product_ids' @> jsonb_build_array(?::uuid,?::uuid)
                FROM iam_audit_log WHERE action='MEMBERSHIP_REMOVE' AND tenant_id=? AND membership_id=?
                """, Boolean.class, iam, product, tenant, member)).isTrue();
        assertThat(redis.opsForValue().get(AuthStateKey.authorization(tenant,member,iam).value())).isEqualTo("2");
        UUID next = jdbc.queryForObject("INSERT INTO iam_account_tenant(tenant_id,account_id) VALUES (?,?) RETURNING id",
                UUID.class,tenant,account);
        assertThat(next).isNotEqualTo(member);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_member_grant WHERE membership_id=?",Integer.class,next)).isZero();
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
        members.update(first, first.tenantId(), relation(id, first.tenantId()), 1, new Patch(true, "本地名称", null));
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
        var key = new AuthStateKey(stateKey(jdbc, id, tenant));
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
        members.update(actor, tenant, relation(id, tenant), 1, new Patch(true, "甲", null));
        members.update(other, other.tenantId(), relation(id, other.tenantId()), 1, new Patch(true, "乙", null));
        var otherKey = new AuthStateKey(stateKey(jdbc, id, other.tenantId()));
        redis.opsForValue().set(otherKey.value(), otherKey.readSnapshot(jdbc));
        assertThat(members.update(actor, tenant, relation(id, tenant), 1, new Patch(true, null, null))).isEmpty();
        assertThat(jdbc.queryForObject("""
                SELECT coalesce(member_name, display_name) FROM iam_account_tenant JOIN iam_account USING(account_id)
                WHERE account_id=? AND tenant_id=? AND membership_version=1
                """, String.class, id, tenant)).isEqualTo("139****1111");
        var patch = new Patch(true, "新名", Status.DISABLED);
        UUID membership = relation(id, tenant);
        members.update(actor, tenant, membership, 1, patch);
        assertThatThrownBy(() -> members.update(actor, tenant, membership, 1, patch)).hasMessage("RESOURCE_CONFLICT");
        members.update(actor, tenant, membership, 2, patch);
        assertThat(jdbc.queryForObject("""
                SELECT member_name='新名' AND status='DISABLED' AND iam_role='MEMBER' AND membership_version=2
                FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Boolean.class, tenant, id)).isTrue();
        assertPublished(id, tenant);
        members.update(actor, tenant, membership, 2, new Patch(false, null, Status.ACTIVE));
        assertThat(version(tenant, id)).isEqualTo(3);
        members.remove(actor, tenant, membership, 3);
        assertPublished(id, tenant);
        assertThat(jdbc.queryForObject("""
                SELECT status='REMOVED' AND removed_at IS NOT NULL AND member_name='新名' AND membership_version=4
                FROM iam_account_tenant WHERE tenant_id=? AND account_id=?
                """, Boolean.class, tenant, id)).isTrue();
        assertThatThrownBy(() -> members.update(actor, tenant, membership, 4, patch)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.update(actor, tenant, membership, 4, new Patch(false, null, Status.ACTIVE)))
                .hasMessage("RESOURCE_CONFLICT");
        assertThat(jdbc.queryForList("""
                SELECT action FROM iam_audit_log WHERE membership_id=? AND subject_account_id=?
                  AND before_version+1=after_version ORDER BY after_version
                """, String.class, membership, id))
                .containsExactly("MEMBERSHIP_DISABLE", "MEMBERSHIP_ENABLE", "MEMBERSHIP_REMOVE");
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
    void renameRejectsSessionThatExpiresWhileWaitingForRefreshRollback(
            @Autowired AuthStateService states, @Autowired RefreshTokenStore sessions, @Autowired MembershipAudit audit,
            @Autowired Optional<ProductAdminService> admins) {
        Actor actor = admin("sessionwait");
        UUID tenant = actor.tenantId();
        UUID membership = relation(join(tenant, "13900002224"), tenant);
        var deadline = jdbc.queryForObject("""
                UPDATE iam_refresh_session SET idle_expires_at=absolute_expires_at
                WHERE session_id=? RETURNING absolute_expires_at
                """, Timestamp.class, actor.sid()).toInstant();
        var clock = new AdjustableClock(deadline.minusSeconds(30));
        var service = new MemberService(jdbc, transaction, states, clock, sessions, audit,
                new TenantAdminAccess(jdbc, clock), admins);

        try (var worker = Executors.newSingleThreadExecutor()) {
            var rename = transaction.execute(tx -> {
                // 模拟刷新事务占用同一会话，等改名请求确实被阻塞后再推进到期时间并回滚。
                jdbc.query("SELECT session_id FROM iam_refresh_session WHERE session_id=? FOR UPDATE",
                        row -> {}, actor.sid());
                int owner = jdbc.queryForObject("SELECT pg_backend_pid()", Integer.class);
                var result = worker.submit(() -> service.update(actor, tenant, membership, 1, new Patch(true, "不应写入", null)));
                await().atMost(Duration.ofSeconds(8)).until(() -> jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid)))
                        """, Boolean.class, owner));
                clock.advance(Duration.ofSeconds(30));
                tx.setRollbackOnly();
                return result;
            });
            assertThatThrownBy(() -> rename.get(15, TimeUnit.SECONDS))
                    .hasCauseInstanceOf(BusinessException.class).hasRootCauseMessage("SESSION_REVOKED");
        }
        assertThat(jdbc.queryForObject("""
                SELECT member_name IS NULL AND status='ACTIVE' AND membership_version=1
                FROM iam_account_tenant WHERE id=?
                """, Boolean.class, membership)).isTrue();
    }

    @Test
    void revokedOperatorCannotWriteWithAnotherActiveSession() {
        Actor actor = admin("sessionguard");
        UUID tenant = actor.tenantId();
        UUID id = join(tenant, "13900002223");
        UUID membership = relation(id, tenant);
        var live = signedIn(actor.accountId(), tenant);
        jdbc.update("UPDATE iam_refresh_session SET status='REVOKED', revoked_at=now() WHERE session_id=?", actor.sid());
        assertThatThrownBy(() -> members.remove(actor, tenant, membership, 1)).hasMessage("SESSION_REVOKED");
        assertThatThrownBy(() -> members.update(actor, tenant, membership, 1, new Patch(true, "不应写入", null)))
                .hasMessage("SESSION_REVOKED");
        members.update(live, tenant, membership, 1, new Patch(false, null, Status.DISABLED));
        assertThat(jdbc.queryForObject("SELECT member_name IS NULL AND status='DISABLED' FROM iam_account_tenant WHERE id=?",
                Boolean.class, membership)).isTrue();
    }

    @Test
    void protectsDedicatedAndLastAdminAndRejectsCrossTenantWrites() {
        var actor = admin("protect");
        UUID tenant = actor.tenantId();
        UUID id = actor.accountId();
        var disable = new Patch(true, "禁止", Status.DISABLED);
        assertThatThrownBy(() -> members.update(actor, tenant, relation(id, tenant), 1, disable)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.update(actor, tenant, relation(id, tenant), 1, new Patch(false, null, null)))
                .hasMessage("INVALID_REQUEST");
        assertThat(version(tenant, id)).isOne();
        UUID person = join(tenant, "13900002222");
        jdbc.update("UPDATE iam_account_tenant SET iam_role='TENANT_ADMIN' WHERE account_id=?", person);
        assertThatThrownBy(() -> members.update(actor, tenant, relation(id, tenant), 1, disable)).hasMessage("RESOURCE_CONFLICT");
        assertThatThrownBy(() -> members.remove(new Actor(person, tenant), tenant, relation(id, tenant), 1))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.remove(actor, tenant, relation(id, tenant), 1)).hasMessage("RESOURCE_CONFLICT");
        var other = admin("outside");
        assertThatThrownBy(() -> members.update(other, tenant, relation(person, tenant), 1, disable)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> members.remove(other, other.tenantId(), relation(person, tenant), 1)).hasMessage("NOT_FOUND");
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
        var other = signedIn(person, tenant);
        var platform = PlatformSessions.bootstrap(jdbc);

        // 模拟保护已提交、业务尚未写入时进程退出。
        String key = stateKey(jdbc, admin.accountId(), tenant);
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
        boolean second = disableMembership(signedIn(person, tenant));
        assertThat(first.get(15, TimeUnit.SECONDS)).isNotEqualTo(second);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account_tenant WHERE tenant_id=? AND status='ACTIVE' AND iam_role='TENANT_ADMIN'
                """, Integer.class, tenant)).isOne();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key LIKE ?",
                Integer.class, "iam:membership:%:" + tenant + ":%")).isZero();
    }

    private boolean disableMembership(Actor actor) {
        try {
            members.update(actor, actor.tenantId(), relation(actor.accountId(), actor.tenantId()), 1, new Patch(false, null, Status.DISABLED));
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
        members.update(actor, tenant, relation(person, tenant), 1, new Patch(true, "原名", null));
        jdbc.update("UPDATE iam_account_tenant SET membership_version=9007199254740991 WHERE account_id=?", person);
        var patch = new Patch(true, "新名", Status.DISABLED);
        assertThatThrownBy(() -> members.update(actor, tenant, relation(person, tenant), 9007199254740991L, patch)).hasMessage("RESOURCE_CONFLICT");
        assertThat(jdbc.queryForObject("""
                SELECT member_name='原名' AND status='ACTIVE' AND NOT EXISTS
                    (SELECT FROM iam_auth_state_guard WHERE state_key=?)
                FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                """, Boolean.class, stateKey(jdbc, person, tenant), person, tenant)).isTrue();
    }
}
