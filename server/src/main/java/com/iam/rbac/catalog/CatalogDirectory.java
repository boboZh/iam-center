package com.iam.rbac.catalog;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.org.query.NodeQueryService.StaleCursor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CatalogDirectory {
    public record Scope(UUID tenantId, UUID accountId, UUID membershipId, UUID sessionId, UUID roleId,
                        String contextVersion, long authzVersion) {}
    private record Binding(Scope scope, UUID product, CatalogAccess.Version version,
                           long policy, boolean templates, int limit) {}

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Permission(String permissionCode, String name, String module, String[] clients,
                             String scopeKind, boolean qualification, boolean configurable) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Template(UUID templateId, String templateCode, String name, String scopeType,
                           String[] permissionCodes) {}
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Page(List<?> items, String nextCursor, long catalogVersion, UUID productId) {}

    private final JdbcTemplate jdbc;
    private final CatalogAccess access;
    private final Clock clock;
    private final SecretKey key;
    private static final ObjectMapper JSON = new ObjectMapper();

    public CatalogDirectory(JdbcTemplate jdbc, CatalogAccess access, Clock clock) throws GeneralSecurityException {
        this.jdbc = jdbc;
        this.access = access;
        this.clock = clock;
        key = KeyGenerator.getInstance("HmacSHA256").generateKey();
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Result<Page> list(Supplier<Scope> authorize, UUID product, boolean templates, int limit, String cursor) {
        Scope scope = authorize.get();
        var version = access.require(scope.tenantId(), product, CatalogAccess.Use.READ);
        long policy = jdbc.query("SELECT policy_revision FROM iam_org_state WHERE tenant_id=?", rs -> {
            if (!rs.next()) throw new BusinessException(ErrorCode.NOT_FOUND);
            return rs.getLong(1);
        }, scope.tenantId());
        var binding = new Binding(scope, product, version, policy, templates, limit);
        // 每版本最多 1000 个权限、100 个模板。固定版本下按唯一业务键排序后偏移稳定。
        int offset = cursor == null ? 0 : read(cursor, binding);
        List<?> items = templates ? templates(product, version.catalog(), offset, limit)
                                  : permissions(product, offset, limit);
        String next = null;
        if (items.size() > limit) {
            next = sign(binding, offset + limit, clock.instant().getEpochSecond() + 300);
            items = items.subList(0, limit);
        }
        return new Result<>(new Page(items, next, version.catalog(), templates ? null : product), policy);
    }

    private List<Permission> permissions(UUID product, int offset, int limit) {
        return jdbc.query("""
                SELECT permission_code,name,module,clients,scope_kind,qualification,configurable FROM iam_permission
                WHERE product_id=? AND status='ACTIVE' ORDER BY permission_code LIMIT ? OFFSET ?
                """, (rs, i) -> new Permission(rs.getString(1), rs.getString(2), rs.getString(3),
                (String[]) rs.getArray(4).getArray(), rs.getString(5), rs.getBoolean(6), rs.getBoolean(7)),
                product, limit + 1, offset);
    }

    private List<Template> templates(UUID product, long version, int offset, int limit) {
        return jdbc.query("""
                SELECT template_id,template_code,name,scope_type,ARRAY(
                    SELECT permission_code FROM iam_template_permission p
                    WHERE p.template_id=t.template_id AND p.product_id=t.product_id ORDER BY permission_code)
                FROM iam_role_template t WHERE product_id=? AND version=?
                ORDER BY template_code LIMIT ? OFFSET ?
                """, (rs, i) -> new Template(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                rs.getString(4), (String[]) rs.getArray(5).getArray()), product, version, limit + 1, offset);
    }

    private String sign(Binding binding, int offset, long expires) {
        try {
            byte[] position = ByteBuffer.allocate(12).putInt(offset).putLong(expires).array();
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            mac.update(JSON.writeValueAsBytes(binding));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    ByteBuffer.allocate(44).put(position).put(mac.doFinal(position)).array());
        } catch (GeneralSecurityException | JsonProcessingException problem) {
            throw new IllegalStateException(problem);
        }
    }

    private int read(String cursor, Binding binding) {
        if (cursor.length() != 59) throw new StaleCursor();
        try {
            var buffer = ByteBuffer.wrap(Base64.getUrlDecoder().decode(cursor));
            int offset = buffer.getInt();
            long expires = buffer.getLong();
            if (expires <= clock.instant().getEpochSecond() || !MessageDigest.isEqual(
                    sign(binding, offset, expires).getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                    cursor.getBytes(java.nio.charset.StandardCharsets.US_ASCII))) throw new StaleCursor();
            return offset;
        } catch (IllegalArgumentException malformed) {
            throw new StaleCursor();
        }
    }
}
