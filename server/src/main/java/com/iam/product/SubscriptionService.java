package com.iam.product;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.token.AuthStateService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class SubscriptionService {
    public enum Status { ACTIVE, DISABLED }
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Subscription(UUID productId, Status status, long startsAt, Long expiresAt) {}
    public record Page(List<Subscription> items, long page, int size, long total) {}
    public record Saved(Subscription subscription, AuthStateService.Result publication, boolean disabledNow) {}

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final AccountAccessService access;
    private final AuthStateService states;
    private final SecurityAudit audit;

    public SubscriptionService(JdbcTemplate jdbc, TransactionTemplate transaction, AccountAccessService access,
                               AuthStateService states, SecurityAudit audit) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.access = access;
        this.states = states;
        this.audit = audit;
    }

    public Page list(UUID actor, UUID tenant, long page, int size) {
        AuthStateTransactions.requireOutsideTransaction();
        return audit.execute(actor, tenant, "SUBSCRIPTION_LIST", "iam_tenant_subscription",
                () -> transaction.execute(tx -> {
                    access.lockPlatformAdmin(actor);
                    if (tenant == null || page < 1 || page > 9007199254740991L || size < 1 || size > 100) {
                        throw new BusinessException(ErrorCode.INVALID_REQUEST);
                    }
                    requireTenant(tenant);
                    // 同一条查询共享快照。即使请求的页为空，左连接也会保留总数。
                    return jdbc.query("""
                            WITH matching AS NOT MATERIALIZED (
                                SELECT product_id, status, extract(epoch FROM starts_at)::bigint AS start_seconds,
                                       extract(epoch FROM expires_at)::bigint AS end_seconds
                                FROM iam_tenant_subscription
                                WHERE tenant_id=?
                            )
                            SELECT counts.total, entries.*
                            FROM (SELECT count(*) AS total FROM matching) counts
                            LEFT JOIN (SELECT * FROM matching ORDER BY product_id LIMIT ? OFFSET ?) entries ON true
                            ORDER BY entries.product_id
                            """, row -> {
                        row.next();
                        long total = row.getLong("total");
                        var items = new ArrayList<Subscription>();
                        do {
                            if (row.getString("product_id") != null) {
                                items.add(new Subscription(row.getObject("product_id", UUID.class),
                                        Status.valueOf(row.getString("status")), row.getLong("start_seconds"),
                                        row.getObject("end_seconds", Long.class)));
                            }
                        } while (row.next());
                        return new Page(items, page, size, total);
                    }, tenant, size, (page - 1) * size);
                }));
    }

    public static boolean requestsDisable(JsonNode body) {
        return body != null && Status.DISABLED.name().equals(body.path("status").textValue());
    }

    public Saved put(UUID actor, UUID tenant, UUID product, JsonNode body) {
        AuthStateTransactions.requireOutsideTransaction();
        return audit.execute(actor, tenant, "SUBSCRIPTION_PUT", String.valueOf(product), () -> {
            Subscription input = parse(product, body);
            String code = transaction.execute(tx -> {
                access.lockPlatformAdmin(actor);
                if (tenant == null) {
                    throw new BusinessException(ErrorCode.INVALID_REQUEST);
                }
                return lockProduct(product);
            });
            var key = new AuthStateKey("iam:entitlement:" + tenant + ":" + code);
            var disabledNow = new AtomicBoolean();
            var publication = states.change(List.of(key), () -> {
                access.lockPlatformAdmin(actor);
                requireTenant(tenant);
                // 与整体启停互斥，持有共享锁直到本次写入和 Outbox 一同提交。
                lockProduct(product);
                // 准备和写入时都加锁复核，以写事务所见的原状态为准。新建停用行和重复停用不计成功告警。
                jdbc.query("""
                        SELECT status, entitlement_version=9007199254740991 AND
                            (status, starts_at, expires_at) IS DISTINCT FROM
                            (?, to_timestamp(?), to_timestamp(?)) AS exhausted
                        FROM iam_tenant_subscription WHERE tenant_id=? AND product_id=? FOR UPDATE
                        """, rows -> {
                    boolean exists = rows.next();
                    if (exists && rows.getBoolean("exhausted")) {
                        throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                    }
                    disabledNow.set(exists && input.status() == Status.DISABLED
                            && "ACTIVE".equals(rows.getString("status")));
                    return null;
                }, input.status().name(), input.startsAt(), input.expiresAt(), tenant, product);
            }, () -> save(tenant, input));
            return new Saved(input, publication, disabledNow.get());
        });
    }

    private void save(UUID tenant, Subscription input) {
        jdbc.update("""
                INSERT INTO iam_tenant_subscription AS s(tenant_id, product_id, status, starts_at, expires_at)
                VALUES (?, ?, ?, to_timestamp(?), to_timestamp(?))
                ON CONFLICT (tenant_id, product_id) DO UPDATE
                SET status=excluded.status, starts_at=excluded.starts_at, expires_at=excluded.expires_at,
                    entitlement_version=s.entitlement_version+1
                WHERE (s.status, s.starts_at, s.expires_at) IS DISTINCT FROM
                      (excluded.status, excluded.starts_at, excluded.expires_at)
                """, tenant, input.productId(), input.status().name(), input.startsAt(), input.expiresAt());
    }

    private String lockProduct(UUID id) {
        return jdbc.queryForList("SELECT product_code FROM iam_product WHERE id=? FOR SHARE", String.class, id)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
    }

    private void requireTenant(UUID id) {
        if (jdbc.queryForList("SELECT tenant_id FROM iam_tenant WHERE tenant_id=? FOR SHARE", UUID.class, id)
                .isEmpty()) {
            throw new BusinessException(ErrorCode.NOT_FOUND);
        }
    }

    // 保留 JSON 类型及显式 null，避免缺失截止时间或自动类型转换导致意外永久授权。
    private static Subscription parse(UUID product, JsonNode body) {
        if (product == null || body == null || !body.isObject() || body.size() != 3 || !body.has("expires_at")) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        Status status;
        if (requestsDisable(body)) {
            status = Status.DISABLED;
        } else if (Status.ACTIVE.name().equals(body.path("status").textValue())) {
            status = Status.ACTIVE;
        } else {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        long start = seconds(body.path("starts_at"));
        Long end = body.get("expires_at").isNull() ? null : seconds(body.get("expires_at"));
        if (end != null && end <= start) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return new Subscription(product, status, start, end);
    }

    private static long seconds(JsonNode node) {
        if (!node.isIntegralNumber() || !node.canConvertToLong() || node.longValue() < 0
                || node.longValue() > 253402300799L) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return node.longValue();
    }
}
