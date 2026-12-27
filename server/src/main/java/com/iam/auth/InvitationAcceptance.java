package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.UUID;

import com.iam.audit.MembershipAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
final class InvitationAcceptance {
    private final AccountService accounts;
    private final PortalSession portal;
    private final JdbcTemplate jdbc;
    private final MembershipAudit audit;
    private final TransactionTemplate tx;
    private final Clock clock;

    InvitationAcceptance(AccountService accounts, PortalSession portal, JdbcTemplate jdbc,
                         TransactionTemplate tx, Clock clock, MembershipAudit audit) {
        this.audit = audit;
        this.tx = tx;
        this.clock = clock;
        this.accounts = accounts;
        this.portal = portal;
        this.jdbc = jdbc;
    }

    record Person(UUID account, long version) {}

    record Joined(UUID account, long version, UUID membership) {}

    Joined accept(InvitationFlow.Verified verified) {
        var invitation = verified.invitation();
        return tx.execute(status -> {
            var person = resolve(verified);
            String name = lockInvitation(invitation);
            checkIdentity(verified, person.account(), person.version());
            if (Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS (SELECT FROM iam_account_tenant WHERE account_id=? AND tenant_id=? AND status='DISABLED')
                    """, Boolean.class, person.account(), invitation.tenant()))) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
            var inserted = jdbc.queryForList("""
                    INSERT INTO iam_account_tenant(account_id,tenant_id,member_name,iam_role,join_invitation_id)
                    VALUES (?,?,?,'MEMBER',?) ON CONFLICT DO NOTHING RETURNING id
                    """, UUID.class, person.account(), invitation.tenant(), name, invitation.id());
            if (inserted.size() != 1) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            markAccepted(invitation, person.account(), Timestamp.from(clock.instant()));
            UUID membership = inserted.getFirst();
            audit.append(person.account(), invitation.tenant(), membership, person.account(),
                    MembershipAudit.Change.JOIN, null, 1, invitation.id());
            return new Joined(person.account(), person.version(), membership);
        });
    }

    // 与管理端保持账号、租户、邀请的锁顺序。等待锁之后重新取时，防止跨过截止时间。
    private String lockInvitation(InvitationFlow.Pending invitation) {
        if (jdbc.queryForList("SELECT tenant_id FROM iam_tenant WHERE tenant_id=? AND status='ACTIVE' FOR SHARE",
                UUID.class, invitation.tenant()).isEmpty()) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=?)",
                Boolean.class, "iam:tenant:" + invitation.tenant()))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        return jdbc.query("""
                SELECT member_name,status,expires_at FROM iam_tenant_invitation i
                WHERE invitation_id=? AND tenant_id=? AND phone=?
                  AND ARRAY(SELECT product_id FROM iam_invitation_product WHERE invitation_id=i.invitation_id
                            ORDER BY position)=?::uuid[] FOR UPDATE
                """, rows -> {
            if (!rows.next()) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            if ("ACCEPTED".equals(rows.getString("status"))) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            if (!"PENDING".equals(rows.getString("status"))
                    || !clock.instant().isBefore(rows.getTimestamp("expires_at").toInstant())) {
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            return rows.getString("member_name");
        }, invitation.id(), invitation.tenant(), invitation.phone(),
                new SqlArrayValue("uuid", invitation.products().stream().map(InvitationFlow.Product::id).toArray()));
    }

    private void markAccepted(InvitationFlow.Pending invitation, UUID account, Timestamp now) {
        if (jdbc.update("""
                UPDATE iam_tenant_invitation SET status='ACCEPTED',accepted_account_id=?,accepted_at=?,updated_at=?
                WHERE invitation_id=? AND status='PENDING' AND expires_at>?
                """, account, now, now, invitation.id(), now) != 1) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
    }

    // personalForMembership 要求已有事务，在手机号锁下创建或复用，不依赖任何业务租户。
    Person resolve(InvitationFlow.Verified verified) {
        UUID account = accounts.personalForMembership(verified.invitation().phone()).accountId();
        long version = jdbc.queryForObject("SELECT account_token_version FROM iam_account WHERE account_id=?",
                Long.class, account);
        return checkIdentity(verified, account, version);
    }

    private Person checkIdentity(InvitationFlow.Verified verified, UUID account, long version) {
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=?)",
                Boolean.class, "iam:account:ver:" + account))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        var session = verified.visitor().identity();
        if (session != null) {
            if (!session.account().equals(account) || session.version() != version) {
                throw new BusinessException(ErrorCode.SESSION_REVOKED);
            }
            portal.requireCurrent(session);
        }
        return new Person(account, version);
    }
}
