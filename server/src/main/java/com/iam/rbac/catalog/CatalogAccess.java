package com.iam.rbac.catalog;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class CatalogAccess {
    public static final UUID MANAGEMENT = com.iam.org.affiliation.GrantScope.IAM;

    public enum Use { READ, CONFIGURE, ASSIGN, REVOKE, DISABLE }
    public record Version(long catalog, long entitlement) {}

    private final JdbcTemplate jdbc;

    public CatalogAccess(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // 仅判断产品/订阅边界，调用方仍须校验管理权限与目标。撤权和停用不能依赖有效订阅。
    public Version require(UUID tenant, UUID product, Use use) {
        return jdbc.query("""
                SELECT coalesce(d.catalog_version,1), coalesce(s.entitlement_version,0),
                       p.status='ACTIVE' AND s.status='ACTIVE' AND s.starts_at<=statement_timestamp()
                       AND (s.expires_at IS NULL OR s.expires_at>statement_timestamp()) AS subscribed
                FROM iam_permission_domain d
                FULL JOIN iam_product p ON p.id=d.business_product_id
                LEFT JOIN iam_tenant_subscription s ON s.product_id=p.id AND s.tenant_id=?
                WHERE d.product_id=? OR (? AND d.product_id IS NULL AND p.id=?)
                """, rs -> {
            if (!rs.next()) throw new BusinessException(ErrorCode.NOT_FOUND);
            if (!MANAGEMENT.equals(product) && use != Use.REVOKE && use != Use.DISABLE && !rs.getBoolean(3)) {
                throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            }
            return new Version(rs.getLong(1), rs.getLong(2));
        }, tenant, product, use == Use.READ, product);
    }
}
