package com.iam.tenant;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
class InvitationPolicy {
    private final MemberService members;
    private final JdbcTemplate jdbc;
    private final Clock clock;

    InvitationPolicy(MemberService members, JdbcTemplate jdbc, Clock clock) {
        this.members = members;
        this.jdbc = jdbc;
        this.clock = clock;
    }

    // 管理员、租户及订阅行的锁保留到邀请写入完成。
    @Transactional(propagation = Propagation.MANDATORY)
    public String validate(MemberService.Actor actor, UUID tenant, String phone, String name, UUID product) {
        members.lockInvitationAdmin(actor, tenant);
        MemberService.validateName(name);
        String normalized = InputNormalizer.phone(phone);
        if (Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                    WHERE m.tenant_id=? AND a.phone=? AND a.account_type='PERSONAL' AND m.status<>'REMOVED')
                """, Boolean.class, tenant, normalized))) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
        if (product != null) requireSubscription(tenant, product);
        return normalized;
    }

    private void requireSubscription(UUID tenant, UUID product) {
        var codes = jdbc.queryForList("SELECT product_code FROM iam_product WHERE id=? AND status='ACTIVE' FOR SHARE",
                String.class, product);
        if (codes.isEmpty()) throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
        var periods = jdbc.query("""
                SELECT starts_at,expires_at FROM iam_tenant_subscription
                WHERE tenant_id=? AND product_id=? AND status='ACTIVE' FOR SHARE
                """, (row, i) -> new Period(row.getTimestamp(1), row.getTimestamp(2)), tenant, product);
        Timestamp now = Timestamp.from(clock.instant());
        if (periods.isEmpty() || !periods.getFirst().includes(now)) {
            throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
        }
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=?)",
                Boolean.class, "iam:entitlement:" + tenant + ":" + codes.getFirst()))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private record Period(Timestamp start, Timestamp end) {
        boolean includes(Timestamp time) {
            return !start.after(time) && (end == null || end.after(time));
        }
    }
}
