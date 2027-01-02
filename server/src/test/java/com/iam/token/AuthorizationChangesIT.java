package com.iam.token;

import java.util.List;
import java.util.UUID;

import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthorizationBaseline;
import com.iam.token.AuthorizationChanges.Impact;
import com.iam.token.AuthorizationChanges.Target;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@TestPropertySource(properties="iam.issuer=https://iam.test")
class AuthorizationChangesIT extends SessionFixture {
    @Autowired AuthorizationChanges changes;
    @Autowired AuthStateLookup lookup;
    private UUID product;
    private UUID member;

    @BeforeEach
    void organization() {
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        product = jdbc.queryForObject("SELECT id FROM iam_product WHERE product_code='FORM'",UUID.class);
        member = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE tenant_id=? AND account_id=?",UUID.class,tenant,account);
    }

    private AuthStateLookup.Authority read() {
        return lookup.authoritative(tenant,product,"FORM",account,member,web.getClientId(),sid);
    }

    @Test
    void singleSnapshotAndGuardedChangeRevokeSessionsAndForbidOldCodeAndDelayedFill() {
        var tokens = create("WEB");
        var baseline = read();
        assertThat(baseline.authzVersion()).isEqualTo(baseline.sessionAuthzVersion()).isOne();
        long sequence = jdbc.queryForObject("SELECT authn_seq FROM iam_refresh_session WHERE session_id=?",Long.class,sid);
        String key = AuthStateKey.authorization(tenant,member,product).value();
        assertThat(redis.opsForValue().get(key)).isEqualTo("1");
        assertThat(redis.opsForValue().get(AuthStateKey.org(tenant).value())).isEqualTo("1");
        var cache = new com.iam.infrastructure.AuthStateCache(redis);
        String marker = cache.beginLookup(List.of(key));
        changes.execute(tenant, guard -> {
            guard.require(new Impact(tenant,false,List.of(new Target(member,product))));
            return true;
        });
        cache.recoverLookup(key,"1",marker);
        assertThat(redis.opsForValue().get(key)).isEqualTo("2");
        assertThatThrownBy(this::read).hasMessage("REAUTH_REQUIRED");
        assertThatThrownBy(() -> AuthorizationBaseline.bind(jdbc,tenant,member,"FORM",sequence,1L))
                .hasMessage("SESSION_REVOKED");
        assertThat(jdbc.queryForObject("""
                SELECT status='REVOKED' AND NOT EXISTS (SELECT FROM iam_refresh_token WHERE session_id=? AND revoked_at IS NULL)
                FROM iam_refresh_session WHERE session_id=?
                """,Boolean.class,sid,sid)).isTrue();
        assertThat(tokens.accessToken().getClaimAsString("authz_version")).isEqualTo("1");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key=?",Integer.class,key)).isZero();
    }

    @Test
    void blockedSnapshotAndRollbackDoNotPublishAnUncommittedVersion() {
        create("WEB");
        String key = AuthStateKey.authorization(tenant,member,product).value();
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())",key);
        assertThatThrownBy(this::read).hasMessage("AUTH_STATE_UNAVAILABLE");
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?",key);
        assertThatThrownBy(() -> changes.execute(tenant, guard -> {
            guard.require(new Impact(tenant,false,List.of(new Target(member,product))));
            throw new IllegalStateException("rollback");
        })).hasMessage("rollback");
        assertThat(read().authzVersion()).isOne();
        assertThat(redis.opsForValue().get(key)).isEqualTo("1");
    }

    @Test
    void receiptFoundAfterPreparationReturnsWithoutInvalidatingAgain() {
        create("WEB");
        var first = new java.util.concurrent.atomic.AtomicBoolean(true);
        String response = changes.execute(tenant, guard -> {
            if (first.getAndSet(false)) {
                guard.require(new Impact(tenant,false,List.of(new Target(member,product))));
                throw new AssertionError("首轮必须在写入前退出");
            }
            guard.replayed();
            return "original";
        });
        assertThat(response).isEqualTo("original");
        assertThat(read().authzVersion()).isOne();
        assertThat(redis.opsForValue().get(AuthStateKey.authorization(tenant,member,product).value())).isEqualTo("1");
    }

    @Test
    void restartRepublishesCommittedDirectoryEvenWithoutPendingMarker(
            @Autowired org.springframework.beans.factory.config.AutowireCapableBeanFactory beans) {
        String key = "iam:org:dir:"+tenant;
        redis.opsForValue().set(key,"1");
        jdbc.update("UPDATE iam_org_state SET org_directory_version=3 WHERE tenant_id=?",tenant);
        var restarted = beans.createBean(AuthorizationChanges.class);
        try {
            restarted.publishDirectories();
            assertThat(redis.opsForValue().get(key)).isEqualTo("3");
        } finally {
            beans.destroyBean(restarted);
        }
    }

    @Test
    void sharedChangeKeepsAllTargetsProtectedUntilAllBatchesFinish() {
        create("WEB");
        List<Target> targets = jdbc.query("""
                WITH accounts AS (
                    INSERT INTO iam_account(phone,display_name,account_type)
                    SELECT '136'||lpad(i::text,8,'0'),'Test','PERSONAL' FROM generate_series(1,501) i RETURNING account_id
                )
                INSERT INTO iam_account_tenant(tenant_id,account_id)
                SELECT ?,account_id FROM accounts RETURNING id
                """, (r,i) -> new Target(r.getObject(1,UUID.class),product),tenant);
        var impact = new Impact(tenant,false,targets);
        assertThatThrownBy(() -> changes.execute(tenant, guard -> {
            guard.require(impact);
            throw new com.iam.common.v2.CommandConflict(com.iam.common.v2.CommandConflict.Code.VERSION_CONFLICT);
        })).isInstanceOf(com.iam.common.v2.CommandConflict.class);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_authz_state WHERE tenant_id=? AND reauth_floor>0",
                Integer.class,tenant)).isZero();
        changes.execute(tenant, guard -> {
            guard.require(impact);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key LIKE ?",
                    Integer.class,"iam:authz:"+tenant+":%")).isEqualTo(501);
            return true;
        });
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_authz_state WHERE tenant_id=? AND authz_version=2 AND reauth_floor>0
                """,Integer.class,tenant)).isEqualTo(501);
        assertThat(read().authzVersion()).isOne();
    }
}
