package com.iam.tenant;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.AuthorizationReadFailure;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import com.iam.common.LogSanitizer;
import com.iam.identity.AccountService;
import com.iam.infrastructure.AuthStateKey;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.token.AuthStateService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class MemberService {
    /** 仅从已认证的租户管理会话提取。 */
    public record Actor(UUID accountId, UUID tenantId) {}

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Member(UUID accountId, String displayName, String phoneMasked, String memberStatus,
                         String memberName, String iamRole, long joinedAt) {}

    public record Added(Member member, boolean created, String initialPassword, AuthStateService.Result publication) {
        @Override
        public String toString() {
            return "Added[accountId=" + member.accountId() + ", created=" + created + "]";
        }
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final AccountService accounts;
    private final AuthStateService states;
    private final Clock clock;

    public MemberService(JdbcTemplate jdbc, TransactionTemplate transaction, AccountService accounts,
                         AuthStateService states, Clock clock) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.accounts = accounts;
        this.states = states;
        this.clock = clock;
    }

    public Added add(Actor actor, UUID tenantId, String phone, String memberName) {
        AuthStateTransactions.requireOutsideTransaction();
        requireScope(actor, tenantId);
        validateName(memberName);
        String normalized = InputNormalizer.phone(phone);
        AuthorizationReadFailure.check(() -> requireAdmin(actor, tenantId, false));
        // 预读仅选择事务路径。恢复涉及旧版本，必须在保护协议内重新检查。
        Optional<UUID> removed = jdbc.queryForList("""
                SELECT account_id FROM iam_account JOIN iam_account_tenant m USING(account_id)
                WHERE phone=? AND account_type='PERSONAL' AND tenant_id=? AND m.status='REMOVED'
                """, UUID.class, normalized, tenantId).stream().findFirst();
        if (removed.isPresent()) {
            return restore(actor, tenantId, removed.get(), memberName);
        }

        return transaction.execute(status -> {
            Optional<UUID> existing = personalId(normalized);
            Optional<AccountService.Created> created = existing.isPresent()
                    ? Optional.empty() : accounts.tryCreateForLegacyMembership(normalized);
            UUID id = existing.or(() -> created.map(value -> value.account().accountId()))
                    .or(() -> personalId(normalized))
                    .orElseThrow(() -> new BusinessException(ErrorCode.RESOURCE_CONFLICT));
            lockAndAuthorize(actor, tenantId, id);
            int inserted = jdbc.update("""
                    INSERT INTO iam_account_tenant(account_id, tenant_id, member_name)
                    VALUES (?, ?, ?) ON CONFLICT (account_id, tenant_id) DO NOTHING
                    """, id, tenantId, memberName);
            if (inserted != 1) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            return new Added(member(tenantId, id), created.isPresent(),
                    created.map(AccountService.Created::initialPassword).orElse(null), null);
        });
    }

    private Optional<UUID> personalId(String phone) {
        return jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone=? AND account_type='PERSONAL'",
                UUID.class, phone).stream().findFirst();
    }

    private Added restore(Actor actor, UUID tenantId, UUID id, String name) {
        var restored = new AtomicReference<Member>();
        var result = states.change(List.of(key(id, tenantId)), () -> {
            lockAndAuthorize(actor, tenantId, id);
            if (jdbc.queryForList("""
                    SELECT id FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                    AND status='REMOVED' AND membership_version<9007199254740991 FOR UPDATE
                    """, UUID.class, id, tenantId).isEmpty()) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
        }, () -> {
            int updated = jdbc.update("""
                    UPDATE iam_account_tenant SET status='ACTIVE', removed_at=NULL, iam_role='MEMBER',
                        member_name=?, membership_version=membership_version+1
                    WHERE account_id=? AND tenant_id=? AND status='REMOVED'
                    """, name, id, tenantId);
            if (updated != 1) {
                throw new IllegalStateException("成员恢复失败");
            }
            restored.set(member(tenantId, id));
        });
        return new Added(restored.get(), false, null, result);
    }

    public enum Status { ACTIVE, DISABLED }

    /** namePresent 区分省略称呼和显式传 null 清除称呼。 */
    public record Patch(boolean namePresent, String memberName, Status status) {}

    /** 仅修改称呼时无需发布，返回 empty。 */
    public Optional<AuthStateService.Result> update(Actor actor, UUID tenantId, UUID id, Patch patch) {
        requireScope(actor, tenantId);
        if (id == null || patch == null || (!patch.namePresent() && patch.memberName() != null)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        validateName(patch.memberName());
        if (patch.status() == null) {
            if (!patch.namePresent()) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            transaction.executeWithoutResult(tx -> {
                lockAndAuthorize(actor, tenantId, id);
                int changed = jdbc.update("""
                        UPDATE iam_account_tenant SET member_name=?
                        WHERE account_id=? AND tenant_id=? AND status<>'REMOVED'
                        """, patch.memberName(), id, tenantId);
                if (changed != 1) {
                    throw new BusinessException(ErrorCode.NOT_FOUND);
                }
            });
            return Optional.empty();
        }
        return Optional.of(change(actor, tenantId, id, patch, false));
    }

    public AuthStateService.Result remove(Actor actor, UUID tenantId, UUID id) {
        requireScope(actor, tenantId);
        if (id == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return change(actor, tenantId, id, new Patch(false, null, null), true);
    }

    private static String statusName(Status status) {
        return status == null ? null : status.name();
    }

    private record Target(String status, String role, long version, boolean dedicated) {}

    private AuthStateService.Result change(Actor actor, UUID tenantId, UUID id, Patch patch, boolean remove) {
        String status = remove ? "REMOVED" : statusName(patch.status());
        return states.change(List.of(key(id, tenantId)), () -> {
            lockAndAuthorize(actor, tenantId, id, true);
            Target target = lockTarget(tenantId, id);
            boolean changesAccess = !status.equals(target.status());
            if ((remove && target.dedicated()) || (changesAccess && target.version() == 9_007_199_254_740_991L)) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            if (target.dedicated() && changesAccess && "ACTIVE".equals(target.status()) && "TENANT_ADMIN".equals(target.role())) {
                requireAnotherAdmin(tenantId, id);
            }
        }, () -> {
            int updated = jdbc.update("""
                    UPDATE iam_account_tenant SET member_name=CASE WHEN ? THEN ? ELSE member_name END,
                        removed_at=CASE WHEN ? THEN now() ELSE removed_at END,
                        join_invitation_id=CASE WHEN ? THEN NULL ELSE join_invitation_id END,
                        status=?,
                        membership_version=membership_version + CASE
                            WHEN status<>? THEN 1 ELSE 0 END
                    WHERE account_id=? AND tenant_id=? AND status<>'REMOVED'
                    """, patch.namePresent(), patch.memberName(), remove, remove, status, status, id, tenantId);
            if (updated != 1) {
                throw new IllegalStateException("成员变更失败");
            }
            if (remove) {
                closePendingInvitation(tenantId, id);
            }
        });
    }

    // 兼容添加成员时可能仍有旧邀请。持有租户锁期间一并终结，重新加入须使用新邀请。
    private void closePendingInvitation(UUID tenantId, UUID accountId) {
        var now = Timestamp.from(clock.instant());
        jdbc.update("""
                UPDATE iam_tenant_invitation i
                SET status=CASE WHEN i.expires_at<=? THEN 'EXPIRED' ELSE 'REVOKED' END,
                    revoked_at=CASE WHEN i.expires_at>? THEN GREATEST(i.created_at, ?) END,
                    updated_at=GREATEST(i.created_at, ?)
                FROM iam_account a
                WHERE a.account_id=? AND i.phone=a.phone AND i.tenant_id=? AND i.status='PENDING'
                """, now, now, now, now, accountId, tenantId);
    }

    private Target lockTarget(UUID tenantId, UUID id) {
        return jdbc.query("""
                SELECT m.status, iam_role, membership_version, account_type='TENANT_ADMIN'
                FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                WHERE account_id=? AND tenant_id=? AND m.status<>'REMOVED' FOR UPDATE OF m
                """, (row, index) -> new Target(row.getString(1), row.getString(2),
                row.getLong(3), row.getBoolean(4)), id, tenantId).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
    }

    private void requireAnotherAdmin(UUID tenantId, UUID id) {
        boolean remaining = Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                    WHERE m.tenant_id=? AND m.account_id<>? AND m.iam_role='TENANT_ADMIN'
                    AND a.account_type='TENANT_ADMIN' AND m.status='ACTIVE' AND a.status='ACTIVE'
                    AND NOT EXISTS (SELECT FROM iam_account_tenant other
                        WHERE other.account_id=a.account_id AND other.tenant_id<>m.tenant_id)
                    AND NOT EXISTS (SELECT FROM iam_auth_state_guard g
                        WHERE g.state_key IN (
                            'iam:account:ver:' || a.account_id::text,
                            'iam:membership:' || a.account_id::text || ':' || m.tenant_id::text)))
                """, Boolean.class, tenantId, id));
        if (!remaining) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
    }

    private static AuthStateKey key(UUID id, UUID tenantId) {
        return new AuthStateKey("iam:membership:" + id + ":" + tenantId);
    }

    private static void requireScope(Actor actor, UUID tenantId) {
        if (actor == null || actor.accountId() == null || tenantId == null || !tenantId.equals(actor.tenantId())) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    static void validateName(String name) {
        if (name != null && (name.matches("(?U)\\s*") || name.indexOf(0) >= 0
                || !StandardCharsets.UTF_8.newEncoder().canEncode(name))) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    void lockInvitationAdmin(Actor actor, UUID tenantId) {
        requireScope(actor, tenantId);
        lockAndAuthorize(actor, tenantId, actor.accountId());
    }

    private void lockAndAuthorize(Actor actor, UUID tenantId, UUID target) {
        lockAndAuthorize(actor, tenantId, target, false);
    }

    private void lockAndAuthorize(Actor actor, UUID tenantId, UUID target, boolean guardedChange) {
        // 与全局停用一致，先按固定顺序锁账号，再锁租户，用新快照复核权限。
        AuthorizationReadFailure.check(() -> {
            jdbc.query("SELECT account_id FROM iam_account WHERE account_id IN (?, ?) ORDER BY account_id FOR SHARE",
                    row -> {}, actor.accountId(), target);
            jdbc.query("SELECT tenant_id FROM iam_tenant WHERE tenant_id=? FOR UPDATE", row -> {}, tenantId);
            // 修改自身时，由 AuthStateService 对目标成员键做唯一占用及操作归属检查。
            requireAdmin(actor, tenantId, guardedChange && actor.accountId().equals(target));
        });
    }

    private void requireAdmin(Actor actor, UUID tenantId, boolean guardedSelf) {
        boolean allowed = Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS (
                    SELECT FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                    JOIN iam_tenant t USING(tenant_id)
                    WHERE a.account_id=? AND t.tenant_id=? AND a.status='ACTIVE' AND NOT a.must_change_password
                    AND a.account_type='TENANT_ADMIN' AND t.status='ACTIVE' AND m.status='ACTIVE' AND m.iam_role='TENANT_ADMIN'
                    AND NOT EXISTS (SELECT FROM iam_account_tenant other
                        WHERE other.account_id=a.account_id AND other.tenant_id<>m.tenant_id)
                    AND NOT EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (?, ?, ?)))
                """, Boolean.class, actor.accountId(), tenantId, "iam:account:ver:" + actor.accountId(),
                "iam:tenant:" + tenantId, guardedSelf ? null : key(actor.accountId(), tenantId).value()));
        if (!allowed) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
    }

    /** 调用方须在同一事务内核实目标租户访问权及本人身份或管理权限。 */
    public Member member(UUID tenantId, UUID id) {
        return jdbc.queryForObject("""
                SELECT coalesce(member_name, display_name) AS name, phone, m.status, member_name, iam_role, joined_at
                FROM iam_account JOIN iam_account_tenant m USING(account_id) WHERE tenant_id=? AND account_id=?
                """, (row, index) -> new Member(id, row.getString("name"),
                row.getString("phone") == null ? null : LogSanitizer.maskPhone(row.getString("phone")),
                row.getString("status"), row.getString("member_name"), row.getString("iam_role"),
                row.getTimestamp("joined_at").toInstant().getEpochSecond()), tenantId, id);
    }
}
