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

    /** 签发事务内复读时保持绑定行锁，避免并发解绑后仍按旧归属登录。 */
    public Optional<UUID> owner(String appId, String openid) {
        return jdbc.queryForList("""
                SELECT account_id FROM iam_external_identity
                WHERE provider='WECHAT_MINI' AND app_id=? AND openid=? FOR SHARE
                """, UUID.class, appId, openid).stream().findFirst();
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
    public void bind(UUID account, String phone, String appId, String openid) {
        var current = personal(phone);
        if (!account.equals(current.account())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        AccountAccessService.requireEditable(current.platformRole());
        int inserted = jdbc.update("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI',?,?) ON CONFLICT DO NOTHING
                """, account, appId, openid);
        if (inserted != 1) throw new BusinessException(ErrorCode.IDENTITY_CONFLICT);
    }
}
