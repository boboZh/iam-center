package com.iam.token;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.AuthStateCache;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

@Service
public final class AuthStateLookup {
    public static final String PATH = "/internal/iam/auth-state";

    private final JdbcTemplate jdbc;
    private final AuthStateCache cache;
    private final TransactionTemplate snapshot;
    private final AuthStateTransactions transactions;
    private final MeterRegistry metrics;
    private final Clock clock;
    private final int perMinute;
    private final Map<String, Window> windows = new HashMap<>();

    AuthStateLookup(JdbcTemplate jdbc, AuthStateCache cache, PlatformTransactionManager manager,
                    AuthStateTransactions transactions,
                    MeterRegistry metrics, Clock clock, @Value("${iam.internal.auth-state-per-minute:120}") int perMinute) {
        Assert.isTrue(perMinute > 0, "Invalid auth-state limit");
        this.jdbc = jdbc;
        this.cache = cache;
        this.transactions = transactions;
        this.metrics = metrics;
        this.clock = clock;
        this.perMinute = perMinute;
        snapshot = new TransactionTemplate(manager);
        snapshot.setReadOnly(true);
        snapshot.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }

    // 回源必须能在 Redis 中断时使用。每实例仅按已登记的服务 ID 计数。
    private record Window(long end, int count) {}

    public synchronized void limit(String service) {
        long now = clock.instant().getEpochSecond();
        var window = windows.get(service);
        if (window == null || now >= window.end()) {
            window = new Window(now + 60, 0);
        }
        if (window.count() >= perMinute) {
            metrics.counter("iam.auth.state.lookup.limited").increment();
            throw BusinessException.rateLimited(window.end() - now);
        }
        windows.put(service, new Window(window.end(), window.count() + 1));
    }

    record Context(UUID account, UUID tenant, UUID membership, String product, UUID sid) {
        Map<String, String> keys() {
            var keys = new LinkedHashMap<String, String>();
            keys.put("account", "iam:account:ver:" + account);
            keys.put("tenant", "iam:tenant:" + tenant);
            keys.put("membership", AuthStateKey.membership(account, tenant, membership).value());
            keys.put("entitlement", "iam:entitlement:" + tenant + ":" + product);
            keys.put("session", "iam:session:state:" + sid);
            return keys;
        }
    }

    Map<String, String> read(Context context) {
        AuthStateTransactions.requireOutsideTransaction();
        try {
            // 先拒绝伪造的归属，避免其覆盖其他调用的缓存读标记。在最终快照中再次确认。
            checkOwner(context);
            var keys = context.keys();
            String marker;
            try {
                marker = cache.beginLookup(List.copyOf(keys.values()));
            } catch (DataAccessException unavailable) {
                marker = null;
            }
            var states = snapshot.execute(tx -> load(context, keys));
            return publishLookup(context, keys, states, marker);
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private Map<String,String> publishLookup(Context context, Map<String,String> keys, Snapshot states, String marker) {
        try {
            var result = new LinkedHashMap<String, String>();
            var pending = new ArrayList<String>();
            for (var entry : keys.entrySet()) {
                String name = entry.getValue();
                String value = states.values().get(name);
                result.put(entry.getKey(), value);
                if (states.guards().containsKey(name)) {
                    continue;
                }
                if (marker != null) {
                    try {
                        cache.recoverLookup(name, value, marker);
                        continue;
                    } catch (DataAccessException unavailable) {
                        marker = null;
                    }
                }
                pending.add(name);
            }
            if (!pending.isEmpty()) {
                enqueuePending(context.sid(), keys.get("session"), pending);
                metrics.counter("iam.auth.state.lookup.pending").increment();
            }
            return result;
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    @com.fasterxml.jackson.databind.annotation.JsonNaming(com.fasterxml.jackson.databind.PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Authority(long accountTokenVersion, long tenantVersion, long membershipVersion,
                            long entitlementVersion, long subscriptionStartsAt, Long subscriptionExpiresAt,
                            long sessionExpiresAt, long orgAuthzVersion, long orgDirectoryVersion,
                            long authzVersion, long sessionAuthzVersion) {}

    private record Verified(Snapshot states, Authority result) {}

    /** 证书给出产品，业务请求不提供版本。七个状态、保护和会话归属只取一次可重复读快照。 */
    public Authority authoritative(UUID tenant, UUID product, String audience, UUID account, UUID member,
                                   String client, UUID sid) {
        AuthStateTransactions.requireOutsideTransaction();
        var owner = new Context(account, tenant, member, audience, sid);
        var keys = owner.keys();
        keys.put("structure", AuthStateKey.org(tenant).value());
        keys.put("authorization", AuthStateKey.authorization(tenant, member, product).value());
        try {
            String marker;
            try {
                marker = cache.beginLookup(List.copyOf(keys.values()));
            } catch (DataAccessException unavailable) {
                marker = null;
            }
            Verified verified = snapshot.execute(tx -> {
                var states = load(owner, keys);
                if (!states.guards().isEmpty()) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                var result = session(tenant,product,account,member,client,sid);
                return new Verified(states, result);
            });
            publishLookup(owner, keys, verified.states(), marker);
            checkTime(verified.result());
            return verified.result();
        } catch (BusinessException rejected) {
            if (rejected.code()==ErrorCode.AUTH_CONTEXT_NOT_FOUND) throw new BusinessException(ErrorCode.SESSION_REVOKED);
            throw rejected;
        } catch (DataAccessException | TransactionException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    /** 运行期接口在已有可重复读事务中复核主体，不产生回填或切换快照。 */
    public Authority verifySession(UUID tenant, UUID product, String audience, UUID account, UUID member,
                                   String client, UUID sid) {
        var keys = new ArrayList<>(new Context(account,tenant,member,audience,sid).keys().values());
        keys.add(AuthStateKey.org(tenant).value());
        keys.add(AuthStateKey.authorization(tenant,member,product).value());
        if (jdbc.queryForObject("SELECT EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key=ANY(?))",
                Boolean.class,new SqlArrayValue("text",keys.toArray())))
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        return session(tenant,product,account,member,client,sid);
    }

    private Authority session(UUID tenant, UUID product, UUID account, UUID member, String client, UUID sid) {
        var result = jdbc.query("""
                SELECT a.account_token_version,t.tenant_version,m.membership_version,e.entitlement_version,
                  e.starts_at,e.expires_at,least(s.idle_expires_at,s.absolute_expires_at) AS deadline,
                  o.org_authz_version,o.org_directory_version,z.authz_version,s.authz_version,
                  s.authn_seq>z.reauth_floor AND s.authz_version=z.authz_version AS fresh,
                  s.status='ACTIVE' AND a.status='ACTIVE' AND t.status='ACTIVE' AND m.status='ACTIVE'
                    AND a.account_type='PERSONAL' AND s.account_token_version=a.account_token_version
                    AND s.tenant_version=t.tenant_version AND s.membership_version=m.membership_version
                    AND s.entitlement_version=e.entitlement_version AS valid,
                  p.status='ACTIVE' AND e.status='ACTIVE' AS subscribed
                FROM iam_refresh_session s JOIN iam_account a USING(account_id)
                JOIN iam_tenant t USING(tenant_id) JOIN iam_org_state o USING(tenant_id)
                JOIN iam_account_tenant m ON m.id=s.membership_id AND m.tenant_id=s.tenant_id AND m.account_id=s.account_id
                JOIN oauth2_registered_client c ON c.client_id=s.client_id
                JOIN iam_client_metadata cm ON cm.registered_client_id=c.id AND cm.client_type=s.client_type
                JOIN iam_product p ON p.id=cm.product_id AND p.product_code=s.audience
                JOIN iam_tenant_subscription e ON e.tenant_id=s.tenant_id AND e.product_id=p.id
                JOIN iam_authz_state z ON z.tenant_id=s.tenant_id AND z.membership_id=m.id AND z.product_id=p.id
                WHERE s.session_id=? AND s.client_id=? AND p.id=? AND s.tenant_id=? AND s.account_id=? AND s.membership_id=?
                """, rs -> {
            if (!rs.next()) throw new BusinessException(ErrorCode.SESSION_REVOKED);
            if (!rs.getBoolean("fresh")) throw new BusinessException(ErrorCode.REAUTH_REQUIRED);
            if (!rs.getBoolean("valid")) throw new BusinessException(ErrorCode.SESSION_REVOKED);
            if (!rs.getBoolean("subscribed")) throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            return new Authority(rs.getLong(1),rs.getLong(2),rs.getLong(3),rs.getLong(4),
                    rs.getTimestamp(5).toInstant().getEpochSecond(),
                    rs.getTimestamp(6)==null ? null : rs.getTimestamp(6).toInstant().getEpochSecond(),
                    rs.getTimestamp(7).toInstant().getEpochSecond(),rs.getLong(8),rs.getLong(9),
                    rs.getLong(10),rs.getLong(11));
        }, sid,client,product,tenant,account,member);
        checkTime(result);
        return result;
    }

    private void checkTime(Authority state) {
        long now = clock.instant().getEpochSecond();
        if (now >= state.sessionExpiresAt()) throw new BusinessException(ErrorCode.SESSION_REVOKED);
        if (now < state.subscriptionStartsAt() || state.subscriptionExpiresAt()!=null && now >= state.subscriptionExpiresAt())
            throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
    }

    private void enqueuePending(UUID sid, String sessionKey, List<String> pending) {
        transactions.execute(pending, ordered -> {
            // 与全局退出保持相同锁序，先锁会话，再登记任何 Outbox 键。
            var names = new ArrayList<>(ordered);
            if (names.contains(sessionKey) && jdbc.queryForList("""
                    SELECT session_id FROM iam_refresh_session WHERE session_id=? FOR SHARE
                    """, UUID.class, sid).isEmpty()) {
                // 快照读取后会话已归档，其余主体仍需补偿。
                names.remove(sessionKey);
            }
            if (!names.isEmpty()) {
                // 不替换已有 guard_id、退避或正在发布的撤销任务。
                jdbc.update("""
                        INSERT INTO iam_auth_state_outbox(state_key)
                        SELECT unnest(?::text[]) ON CONFLICT DO NOTHING
                        """, new SqlArrayValue("text", names.toArray()));
            }
        });
    }

    private void checkOwner(Context context) {
        boolean matches = jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_refresh_session
                    WHERE session_id=? AND account_id=? AND tenant_id=? AND membership_id=? AND audience=?)
                """, Boolean.class, context.sid(), context.account(), context.tenant(), context.membership(), context.product());
        if (!matches) {
            throw new BusinessException(ErrorCode.AUTH_CONTEXT_NOT_FOUND);
        }
    }

    private record Snapshot(Map<String, String> values, Map<String, String> guards) {}

    private Snapshot load(Context context, Map<String, String> keys) {
        checkOwner(context);
        var guarded = keys.entrySet().stream().filter(entry -> !entry.getKey().equals("session"))
                .map(entry -> new AuthStateKey(entry.getValue())).toList();
        var values = AuthStateKey.readSnapshots(jdbc, guarded);
        if (values.size() != guarded.size()) {
            throw new BusinessException(ErrorCode.AUTH_CONTEXT_NOT_FOUND);
        }
        var guards = new HashMap<String, String>();
        jdbc.query("""
                SELECT state_key,json_build_object('status','BLOCKED','operationId',operation_id)::text
                FROM iam_auth_state_guard WHERE state_key=ANY(?)
                """, row -> { guards.put(row.getString(1), row.getString(2)); },
                new SqlArrayValue("text", keys.values().toArray()));
        values.putAll(guards);
        values.put(keys.get("session"), AuthStateService.sessionSnapshot(jdbc, context.sid()));
        return new Snapshot(values, guards);
    }
}
