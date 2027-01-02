package com.iam.product;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.rbac.catalog.BuiltinRoles;
import com.iam.token.AuthStateService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class ProductService {
    public enum Status { ACTIVE, DISABLED }
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Product(UUID productId, String productCode, String productName, Status status,
                          String defaultWebClientId, String entryUrl) {
        public Product(UUID productId, String productCode, String productName, Status status) {
            this(productId, productCode, productName, status, null, null);
        }
    }
    public record Page(List<Product> items, long page, int size, long total) {}

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final AccountAccessService access;
    private final AuthStateService states;
    private final SecurityAudit audit;

    public ProductService(JdbcTemplate jdbc, TransactionTemplate transaction, AccountAccessService access,
                          AuthStateService states, SecurityAudit audit) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.access = access;
        this.states = states;
        this.audit = audit;
    }

    public Product create(UUID actor, String code, String name) {
        UUID id = UUID.randomUUID();
        AuthStateTransactions.requireOutsideTransaction();
        return audit.execute(actor, null, "PRODUCT_CREATE", id.toString(), () -> transaction.execute(tx -> {
            access.lockPlatformAdmin(actor);
            validateName(name);
            if (code == null || !code.matches("[A-Z][A-Z0-9_]{0,31}") || code.equals("IAM_ADMIN")) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            if (jdbc.update("""
                    INSERT INTO iam_product(id, product_code, product_name) VALUES (?, ?, ?)
                    ON CONFLICT (product_code) DO NOTHING
                    """, id, code, name) != 1) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            return new Product(id, code, name, Status.ACTIVE);
        }));
    }

    public Page list(UUID actor, long page, int size, String keyword) {
        AuthStateTransactions.requireOutsideTransaction();
        return audit.execute(actor, null, "PRODUCT_LIST", "iam_product", () -> transaction.execute(tx -> {
            access.lockPlatformAdmin(actor);
            if (page < 1 || page > 9007199254740991L || size < 1 || size > 100
                    || keyword != null && (keyword.isEmpty() || keyword.indexOf(0) >= 0)) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            String term = keyword == null ? "" : keyword;
            // 同一条查询共享快照。即使请求的页为空，左连接也会保留总数。
            return jdbc.query("""
                    WITH matching AS NOT MATERIALIZED (
                        SELECT id, product_code, product_name, status, default_web_client_id, entry_url
                        FROM iam_product
                        WHERE strpos(lower(product_code), lower(?)) > 0 OR strpos(lower(product_name), lower(?)) > 0
                    )
                    SELECT counts.total, entries.*
                    FROM (SELECT count(*) AS total FROM matching) counts
                    LEFT JOIN (SELECT * FROM matching ORDER BY product_code LIMIT ? OFFSET ?) entries ON true
                    ORDER BY entries.product_code
                    """, row -> {
                row.next();
                long total = row.getLong("total");
                var items = new ArrayList<Product>();
                do {
                    if (row.getString("product_code") != null) {
                        items.add(new Product(row.getObject("id", UUID.class), row.getString("product_code"),
                                row.getString("product_name"), Status.valueOf(row.getString("status")),
                                row.getString("default_web_client_id"), row.getString("entry_url")));
                    }
                } while (row.next());
                return new Page(items, page, size, total);
            }, term, term, size, (page - 1) * size);
        }));
    }

    public AuthStateService.Result update(UUID actor, UUID id, String name, Status status) {
        return update(actor, id, name, status, null);
    }

    // 未提供入口时保留原配置，显式提交两个 null 时清空。
    public AuthStateService.Result update(UUID actor, UUID id, String name, Status status, WebEntry entry) {
        AuthStateTransactions.requireOutsideTransaction();
        return audit.execute(actor, null, "PRODUCT_UPDATE", String.valueOf(id), () -> {
            List<AuthStateKey> keys = transaction.execute(tx -> {
                access.lockPlatformAdmin(actor);
                if (id == null || name == null && status == null && entry == null) {
                    throw new BusinessException(ErrorCode.INVALID_REQUEST);
                }
                if (name != null) {
                    validateName(name);
                }
                var affected = affectedKeys(id, status);
                validateEntry(id, entry);
                // 没有受影响的授权键时，在同一产品行锁内完成变更。
                if (affected.isEmpty()) {
                    updateRow(id, name, status, entry);
                }
                return affected;
            });
            if (keys.isEmpty()) {
                return AuthStateService.Result.PUBLISHED;
            }
            return states.change(keys, () -> {
                access.lockPlatformAdmin(actor);
                if (!keys.equals(affectedKeys(id, status))) {
                    throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                }
                validateEntry(id, entry);
            }, () -> {
                updateRow(id, name, status, entry);
                int updated = jdbc.update("""
                        UPDATE iam_tenant_subscription SET entitlement_version=entitlement_version+1
                        WHERE product_id=?
                        """, id);
                if (updated != keys.size()) {
                    throw new IllegalStateException("产品订阅集合发生变化");
                }
            });
        });
    }

    // 新增订阅必须取得同一产品行的共享锁。准备和提交阶段都核对完整租户集合。
    private List<AuthStateKey> affectedKeys(UUID id, Status status) {
        var product = jdbc.query("SELECT product_code, status FROM iam_product WHERE id=? FOR UPDATE",
                (row, index) -> new LockedProduct(row.getString(1), Status.valueOf(row.getString(2))), id)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
        if (status == null || product.status() == status) {
            return List.of();
        }
        return jdbc.query("""
                SELECT tenant_id, entitlement_version FROM iam_tenant_subscription
                WHERE product_id=? ORDER BY tenant_id FOR UPDATE
                """, (row, index) -> {
            if (row.getLong(2) == 9007199254740991L) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            return new AuthStateKey("iam:entitlement:" + row.getString(1) + ":" + product.code());
        }, id);
    }

    private record LockedProduct(String code, Status status) {}

    private void validateEntry(UUID id, WebEntry entry) {
        if (entry == null || entry.clientId() == null && entry.url() == null) return;
        var callbacks = jdbc.queryForList("""
                SELECT c.redirect_uris FROM oauth2_registered_client c
                JOIN iam_client_metadata m ON m.registered_client_id=c.id
                WHERE c.client_id=? AND m.product_id=? AND m.client_type='WEB'
                FOR SHARE OF c,m
                """, String.class, entry.clientId(), id);
        if (callbacks.isEmpty() || callbacks.getFirst() == null || entry.url() == null
                || !WebEntry.valid(entry.url(), List.of(callbacks.getFirst().split(",")))) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    private void updateRow(UUID id, String name, Status status, WebEntry entry) {
        if (entry != null) {
            jdbc.update("UPDATE iam_product SET default_web_client_id=?, entry_url=? WHERE id=?",
                    entry.clientId(), entry.url(), id);
        }
        if (name == null && status == null) return;
        jdbc.update("""
                UPDATE iam_product SET product_name=coalesce(?,product_name), status=coalesce(?,status)
                WHERE id=?
                """, name, status == null ? null : status.name(), id);
        if (status == Status.ACTIVE) BuiltinRoles.install(jdbc, id, null);
    }

    private static void validateName(String name) {
        if (name == null || name.matches("(?U)\\s*") || name.indexOf(0) >= 0
                || !StandardCharsets.UTF_8.newEncoder().canEncode(name)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }
}
