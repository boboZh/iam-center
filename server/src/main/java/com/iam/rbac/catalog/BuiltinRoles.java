package com.iam.rbac.catalog;

import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class BuiltinRoles {
    private final JdbcTemplate jdbc;

    public BuiltinRoles(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // 预约生效的订阅没有写事件。只补缺失的模板，绝不覆盖既有角色或为成员授权。
    @Scheduled(initialDelayString = "PT1M", fixedDelayString = "PT1M")
    public void activateScheduled() {
        install(jdbc, null, null);
    }

    public static void install(JdbcTemplate jdbc, UUID product, UUID tenant) {
        jdbc.update("""
                WITH pending AS MATERIALIZED (
                    SELECT s.tenant_id, p.id AS product_id, t.template_id, t.template_code, t.name, t.scope_type
                    FROM iam_product p
                    JOIN iam_tenant_subscription s ON s.product_id=p.id
                    JOIN iam_org_state o ON o.tenant_id=s.tenant_id
                    JOIN iam_permission_domain d ON d.business_product_id=p.id
                    JOIN iam_role_template t ON t.product_id=d.product_id AND t.version=d.catalog_version
                    WHERE (?::uuid IS NULL OR p.id=?) AND (?::uuid IS NULL OR s.tenant_id=?)
                      AND p.status='ACTIVE' AND s.status='ACTIVE'
                      AND s.starts_at<=statement_timestamp() AND (s.expires_at IS NULL OR s.expires_at>statement_timestamp())
                      AND NOT EXISTS (
                          SELECT 1 FROM iam_access_role r WHERE r.tenant_id=s.tenant_id AND r.kind='BUILTIN'
                          AND r.builtin_product_id=p.id AND r.builtin_template_code=t.template_code)
                ), added AS (
                    INSERT INTO iam_access_role(tenant_id,name,kind,builtin_product_id,builtin_template_code)
                    SELECT tenant_id,btrim(name),'BUILTIN',product_id,template_code FROM pending
                    ORDER BY product_id,tenant_id,template_code ON CONFLICT DO NOTHING
                    RETURNING tenant_id,id,builtin_product_id,builtin_template_code
                ), domains AS (
                    INSERT INTO iam_role_domain(tenant_id,role_id,product_id,template_id,scope_type)
                    SELECT a.tenant_id,a.id,p.product_id,p.template_id,p.scope_type
                    FROM added a JOIN pending p ON p.tenant_id=a.tenant_id AND p.product_id=a.builtin_product_id
                        AND p.template_code=a.builtin_template_code
                    RETURNING tenant_id,role_id,product_id,template_id
                )
                INSERT INTO iam_role_permission(tenant_id,role_id,product_id,permission_code)
                SELECT d.tenant_id,d.role_id,d.product_id,tp.permission_code FROM domains d
                JOIN iam_template_permission tp USING(template_id,product_id)
                """, product, product, tenant, tenant);
    }
}
