package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountService;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.AuthStateService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
final class InvitationAcceptance {
    private final AccountService accounts;
    private final PortalSession portal;
    private final JdbcTemplate jdbc;
    private final AuthStateService states;
    private final TransactionTemplate tx;
    private final Clock clock;

    InvitationAcceptance(AccountService accounts, PortalSession portal, JdbcTemplate jdbc,
                         TransactionTemplate tx, Clock clock, AuthStateService states) {
        this.states = states;
        this.tx = tx;
        this.clock = clock;
        this.accounts = accounts;
        this.portal = portal;
        this.jdbc = jdbc;
    }

    record Person(UUID account, long version) {}

    Person accept(InvitationFlow.Verified verified) {
        var invitation = verified.invitation();
        // 预读只决定是否走已有版本的保护协议。真正的判断在事务内重新执行。
        var removed = jdbc.queryForList("""
                SELECT account_id FROM iam_account JOIN iam_account_tenant m USING(account_id)
                WHERE account_type='PERSONAL' AND phone=? AND tenant_id=? AND m.status='REMOVED'
                """, UUID.class, invitation.phone(), invitation.tenant());
        if (!removed.isEmpty()) return restore(verified, removed.getFirst());
        return tx.execute(status -> {
            var person = resolve(verified);
            String name = lockInvitation(invitation).name();
            if (Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS (SELECT FROM iam_account_tenant WHERE account_id=? AND tenant_id=? AND status='DISABLED')
                    """, Boolean.class, person.account(), invitation.tenant()))) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
            int inserted = jdbc.update("""
                    INSERT INTO iam_account_tenant(account_id,tenant_id,member_name,iam_role,join_invitation_id)
                    VALUES (?,?,?,'MEMBER',?) ON CONFLICT DO NOTHING
                    """, person.account(), invitation.tenant(), name, invitation.id());
            if (inserted != 1) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            markAccepted(invitation, person.account(), Timestamp.from(clock.instant()));
            return person;
        });
    }

    private record Restoration(Person person, String name, Timestamp acceptedAt) {}

    private Person restore(InvitationFlow.Verified verified, UUID account) {
        var invitation = verified.invitation();
        var key = new AuthStateKey("iam:membership:" + account + ":" + invitation.tenant());
        var current = new AtomicReference<Restoration>();
        states.change(List.of(key), () -> {
            // 准备与提交两次校验均只读，不能在保护协议的准备事务中尝试建号。
            var versions = jdbc.queryForList("""
                    SELECT account_token_version FROM iam_account WHERE account_id=? AND phone=?
                    AND account_type='PERSONAL' AND status='ACTIVE' FOR SHARE
                    """, Long.class, account, invitation.phone());
            if (versions.isEmpty()) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            try {
                var person = checkIdentity(verified, account, versions.getFirst());
                var locked = lockInvitation(invitation);
                if (jdbc.queryForList("""
                        SELECT id FROM iam_account_tenant WHERE account_id=? AND tenant_id=? AND status='REMOVED'
                        AND membership_version<9007199254740991 FOR UPDATE
                        """, UUID.class, account, invitation.tenant()).isEmpty()) {
                    throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                }
                var now = Timestamp.from(clock.instant());
                if (!now.before(locked.deadline())) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                current.set(new Restoration(person, locked.name(), now));
            } catch (BusinessException failure) {
                // 等待保护锁期间的状态变化按可补偿的业务拒绝处理。
                if (failure.code() == ErrorCode.INVALID_CREDENTIALS) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
                if (failure.code() == ErrorCode.AUTH_STATE_UNAVAILABLE) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                throw failure;
            }
        }, () -> {
            var locked = current.get();
            markAccepted(invitation, account, locked.acceptedAt());
            if (jdbc.update("""
                    UPDATE iam_account_tenant SET status='ACTIVE',removed_at=NULL,iam_role='MEMBER',member_name=?,
                        membership_version=membership_version+1,join_invitation_id=?
                    WHERE account_id=? AND tenant_id=? AND status='REMOVED'
                    """, locked.name(), invitation.id(), account, invitation.tenant()) != 1) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
        });
        return current.get().person();
    }

    // 与管理端保持账号、租户、邀请的锁顺序。等待锁之后重新取时，防止跨过截止时间。
    private record Locked(String name, Timestamp deadline) {}

    private Locked lockInvitation(InvitationFlow.Pending invitation) {
        if (jdbc.queryForList("SELECT tenant_id FROM iam_tenant WHERE tenant_id=? AND status='ACTIVE' FOR SHARE",
                UUID.class, invitation.tenant()).isEmpty()) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        if (Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key=?)",
                Boolean.class, "iam:tenant:" + invitation.tenant()))) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
        return jdbc.query("""
                SELECT member_name,status,expires_at FROM iam_tenant_invitation
                WHERE invitation_id=? AND tenant_id=? AND phone=? AND target_product_id IS NOT DISTINCT FROM ? FOR UPDATE
                """, rows -> {
            if (!rows.next()) throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            if ("ACCEPTED".equals(rows.getString("status"))) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            if (!"PENDING".equals(rows.getString("status"))
                    || !clock.instant().isBefore(rows.getTimestamp("expires_at").toInstant())) {
                throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
            }
            return new Locked(rows.getString("member_name"), rows.getTimestamp("expires_at"));
        }, invitation.id(), invitation.tenant(), invitation.phone(), invitation.product());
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
