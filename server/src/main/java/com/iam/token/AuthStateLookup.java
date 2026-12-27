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
