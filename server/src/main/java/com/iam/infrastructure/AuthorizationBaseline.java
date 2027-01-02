package com.iam.infrastructure;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;

/** 交互认证的顺序和签发时的授权版本是两条独立基线。仅在原有签发事务中创建状态。 */
public record AuthorizationBaseline(long sequence, long version) {
    public static long interactive(JdbcTemplate jdbc) {
        return jdbc.queryForObject("SELECT nextval('iam_authn_order')", Long.class);
    }

    public static boolean needsLogin(JdbcTemplate jdbc, String hash, UUID tenant, UUID member, UUID product) {
        return jdbc.queryForObject("""
                SELECT NOT EXISTS (SELECT FROM iam_sso_session s
                  LEFT JOIN iam_authz_state z ON z.tenant_id=? AND z.membership_id=? AND z.product_id=?
                  WHERE s.session_hash=? AND s.revoked_at IS NULL AND s.authn_seq>coalesce(z.reauth_floor,0))
                """, Boolean.class, tenant, member, product, hash);
    }

    public static AuthorizationBaseline bind(JdbcTemplate jdbc, UUID tenant, UUID member, String audience,
                                             long sequence, Long expected) {
        if ("IAM_ADMIN".equals(audience)) return new AuthorizationBaseline(sequence, 0);
        var products = jdbc.queryForList("SELECT id FROM iam_product WHERE product_code=? FOR SHARE", UUID.class, audience);
        if (products.isEmpty() || sequence <= 0) throw new BusinessException(ErrorCode.SESSION_REVOKED);
        UUID product = products.getFirst();
        jdbc.query("SELECT tenant_id FROM iam_org_state WHERE tenant_id=? FOR SHARE", row -> {}, tenant);
        jdbc.query("SELECT id FROM iam_account_tenant WHERE tenant_id=? AND id=? FOR SHARE", row -> {}, tenant, member);
        // 没有发布过目录的产品也能建立基础会话。空域没有权限或模板，首次发布仍由真实发布记录决定。
        jdbc.update("""
                INSERT INTO iam_permission_domain(product_id,business_product_id,catalog_version)
                VALUES (?,?,1) ON CONFLICT DO NOTHING
                """, product, product);
        jdbc.update("""
                INSERT INTO iam_authz_state(tenant_id,membership_id,product_id) VALUES (?,?,?)
                ON CONFLICT DO NOTHING
                """, tenant, member, product);
        return jdbc.query("""
                SELECT authz_version,reauth_floor,EXISTS(SELECT FROM iam_auth_state_guard
                  WHERE state_key IN (?,?)) FROM iam_authz_state
                WHERE tenant_id=? AND membership_id=? AND product_id=? FOR SHARE
                """, rs -> {
            if (!rs.next() || rs.getBoolean(3)) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            long version = rs.getLong(1);
            if (sequence <= rs.getLong(2) || expected != null && expected != version)
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            return new AuthorizationBaseline(sequence, version);
        }, "iam:org:authz:" + tenant, "iam:authz:" + tenant + ":" + member + ":" + product, tenant, member, product);
    }
}
