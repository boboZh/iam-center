package com.iam.rbac.catalog;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults;
import com.iam.infrastructure.command.CommandResults.Receipt;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CatalogPublisher {
    private final JdbcTemplate jdbc;
    private final CommandResults commands;

    public CatalogPublisher(JdbcTemplate jdbc, CommandResults commands) {
        this.jdbc = jdbc;
        this.commands = commands;
    }

    @Transactional
    public Receipt publish(String publisher, String productCode, UUID product, UUID key, UUID request,
                           CatalogManifest manifest) {
        // 产品行在首次发布前即存在，与订阅启用的共享锁互斥。同一产品的并发发布串行比较版本。
        if (jdbc.queryForList("SELECT id FROM iam_product WHERE id=? AND product_code=? FOR UPDATE",
                UUID.class, product, productCode).isEmpty()) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return commands.execute("publisher:" + publisher, "publishCatalog:" + product, key,
                manifest.content.getBytes(StandardCharsets.UTF_8),
                () -> save(product, request, manifest)).receipt();
    }

    private Receipt save(UUID product, UUID request, CatalogManifest release) {
        var receipt = new Receipt(product, release.version);
        boolean replay = jdbc.query("""
                SELECT d.catalog_version, r.manifest=?::jsonb
                FROM iam_permission_domain d JOIN iam_catalog_release r
                  ON r.product_id=d.product_id AND r.version=d.catalog_version
                WHERE d.product_id=?
                """, rs -> {
            if (!rs.next() || rs.getLong(1) < release.version) return false;
            if (rs.getLong(1) == release.version && rs.getBoolean(2)) return true;
            throw new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
        }, release.content, product);
        if (replay) return receipt;

        jdbc.update("""
                INSERT INTO iam_permission_domain(product_id,business_product_id,catalog_version)
                VALUES (?,?,?) ON CONFLICT(product_id) DO UPDATE SET catalog_version=excluded.catalog_version
                """, product, product, release.version);
        jdbc.update("""
                INSERT INTO iam_catalog_release(product_id,version,manifest,request_id) VALUES (?,?,?::jsonb,?)
                """, product, release.version, release.content, request);
        // 退役码不可再次发布。保留历史角色关联，运行期只使用 ACTIVE 目录。
        int written = jdbc.update("""
                INSERT INTO iam_permission AS current
                SELECT ?,p.permission_code,p.name,p.module,p.clients,p.scope_kind,p.qualification,p.configurable,'ACTIVE'
                FROM jsonb_to_recordset(?::jsonb->'permissions') AS p(permission_code text,name text,module text,
                    clients text[],scope_kind text,qualification boolean,configurable boolean)
                ON CONFLICT(product_id,permission_code) DO UPDATE SET
                    name=excluded.name,module=excluded.module,clients=excluded.clients,scope_kind=excluded.scope_kind,
                    qualification=excluded.qualification,configurable=excluded.configurable
                WHERE current.status='ACTIVE'
                """, product, release.content);
        if (written != release.permissionCount) throw new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
        jdbc.update("""
                UPDATE iam_permission SET status='RETIRED' WHERE product_id=? AND status='ACTIVE'
                AND permission_code NOT IN (SELECT item->>'permission_code'
                    FROM jsonb_array_elements(?::jsonb->'permissions') item)
                """, product, release.content);
        jdbc.update("""
                WITH templates AS MATERIALIZED (
                    SELECT * FROM jsonb_to_recordset(?::jsonb->'templates')
                        AS t(template_code text,name text,scope_type iam_range_kind,permission_codes text[])
                ), created AS (
                    INSERT INTO iam_role_template(product_id,version,template_code,name,scope_type)
                    SELECT ?,?,template_code,name,scope_type FROM templates
                    RETURNING template_id,product_id,template_code
                )
                INSERT INTO iam_template_permission(template_id,product_id,permission_code)
                SELECT c.template_id,c.product_id,unnest(t.permission_codes)
                FROM created c JOIN templates t USING(template_code)
                """, release.content, product, release.version);
        if (release.templateCount > 0) BuiltinRoles.install(jdbc, product, null);
        return receipt;
    }
}
