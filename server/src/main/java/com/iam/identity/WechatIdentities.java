package com.iam.identity;

import java.util.Optional;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public final class WechatIdentities {
    private final JdbcTemplate jdbc;

    public WechatIdentities(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public record Binding(UUID account, UUID id) {}

    /** 签发事务内复读时保持绑定行锁，避免并发解绑后仍按旧归属登录。 */
    public Optional<Binding> binding(String appId, String openid) {
        return jdbc.query("""
                SELECT account_id,id FROM iam_external_identity
                WHERE provider='WECHAT_MINI' AND app_id=? AND openid=? FOR SHARE
                """, (row, i) -> new Binding(row.getObject(1, UUID.class), row.getObject(2, UUID.class)),
                appId, openid).stream().findFirst();
    }

    public record Personal(UUID account, String platformRole) {}

    public Personal personal(String phone) {
        return jdbc.query("SELECT account_id,platform_role FROM iam_account WHERE account_type='PERSONAL' AND phone=?",
                (row, i) -> new Personal(row.getObject(1, UUID.class), row.getString(2)), phone)
                .stream().findFirst().orElseThrow(BusinessException::unmatchedPhone);
    }

    public void requireBindable(Personal target, String appId, String openid) {
        AccountAccessService.requireEditable(target.platformRole());
        if (Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_external_identity
                WHERE provider='WECHAT_MINI' AND app_id=? AND (account_id=? OR openid=?))
                """, Boolean.class, appId, target.account(), openid))) {
            throw new BusinessException(ErrorCode.IDENTITY_CONFLICT);
        }
    }

    /** 签发事务持有账号状态锁。两条唯一约束负责仲裁不同账号或微信身份的并发绑定。 */
    public UUID bind(UUID account, String phone, String appId, String openid) {
        var current = personal(phone);
        if (!account.equals(current.account())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        AccountAccessService.requireEditable(current.platformRole());
        var inserted = jdbc.queryForList("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI',?,?) ON CONFLICT DO NOTHING RETURNING id
                """, UUID.class, account, appId, openid);
        if (inserted.size() != 1) throw new BusinessException(ErrorCode.IDENTITY_CONFLICT);
        return inserted.getFirst();
    }
}
