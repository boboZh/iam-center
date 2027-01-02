package com.iam.tenant;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.audit.MembershipAudit;
import com.iam.common.AuthorizationReadFailure;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.AuthStateService;
import com.iam.token.RefreshTokenStore;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class MemberService {
    private static final long MAX_VERSION = 9_007_199_254_740_991L;

    /** 仅从已认证的租户管理会话提取。 */
    public record Actor(UUID accountId, UUID tenantId, UUID sid) {
        // 邀请校验只使用账号与企业。成员写入另需复核 sid。
        public Actor(UUID accountId, UUID tenantId) {
            this(accountId, tenantId, null);
        }
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Member(UUID accountId, String displayName, String phoneMasked, String memberStatus,
                         String memberName, String iamRole, long joinedAt) {}

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final AuthStateService states;
    private final Clock clock;
    private final RefreshTokenStore sessions;
    private final MembershipAudit audit;
    private final TenantAdminAccess access;
    private final Optional<ProductAdminService> legacyAdmins;

    public MemberService(JdbcTemplate jdbc, TransactionTemplate transaction,
                         AuthStateService states, Clock clock, RefreshTokenStore sessions, MembershipAudit audit,
                         TenantAdminAccess access, Optional<ProductAdminService> legacyAdmins) {
        this.access = access;
        this.legacyAdmins = legacyAdmins;
        this.sessions = sessions;
        this.audit = audit;
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.states = states;
        this.clock = clock;
    }

    public enum Status { ACTIVE, DISABLED }

    /** namePresent 区分省略称呼和显式传 null 清除称呼。 */
    public record Patch(boolean namePresent, String memberName, Status status) {}

    /** 仅修改称呼时无需发布，返回 empty。 */
    public Optional<AuthStateService.Result> update(Actor actor, UUID tenantId, UUID membership, long expected, Patch patch) {
        requireScope(actor, tenantId);
        if (patch == null || (!patch.namePresent() && (patch.memberName() != null || patch.status() == null))) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        validateName(patch.memberName());
        var target = target(tenantId, membership, expected);
        if (patch.status() == null) {
            transaction.executeWithoutResult(tx -> {
                lockForWrite(actor, target, false, false);
                int changed = jdbc.update("""
                        UPDATE iam_account_tenant SET member_name=?
                        WHERE id=? AND account_id=? AND tenant_id=? AND membership_version=? AND status<>'REMOVED'
                        """, patch.memberName(), membership, target.account(), tenantId, expected);
                if (changed != 1) throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            });
            return Optional.empty();
        }
        return Optional.of(change(actor, target, patch, false));
    }

    public AuthStateService.Result remove(Actor actor, UUID tenantId, UUID membership, long expected) {
        requireScope(actor, tenantId);
        return change(actor, target(tenantId, membership, expected), new Patch(false, null, null), true);
    }

    private record Target(UUID tenant, UUID account, UUID membership, long expected) {}
    private record Locked(String status, String role, boolean dedicated) {}

    // 预读只决定保护键。历史行仍有归属，锁内按终态冲突处理。
    private Target target(UUID tenant, UUID membership, long expected) {
        if (membership == null || expected < 1 || expected > MAX_VERSION) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        UUID account = AuthorizationReadFailure.read(() -> jdbc.queryForList(
                "SELECT account_id FROM iam_account_tenant WHERE id=? AND tenant_id=?",
                UUID.class, membership, tenant)).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
        return new Target(tenant, account, membership, expected);
    }

    private AuthStateService.Result change(Actor actor, Target target, Patch patch, boolean remove) {
        String status = remove ? "REMOVED" : patch.status().name();
        UUID account = target.account();
        UUID tenant = target.tenant();
        var revoked = new ArrayList<UUID>();
        var key = AuthStateKey.membership(account, tenant, target.membership());
        var keys = new ArrayList<AuthStateKey>();
        keys.add(key);
        if (remove) keys.addAll(authorizationKeys(target));
        var result = states.change(keys, () -> {
            var current = lockForWrite(actor, target, true, remove);
            if (remove && !keys.subList(1, keys.size()).equals(authorizationKeys(target)))
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            boolean changesAccess = !status.equals(current.status());
            if ((remove && current.dedicated()) || (changesAccess && target.expected() == MAX_VERSION)) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            if (current.dedicated() && changesAccess && "ACTIVE".equals(current.status())
                    && "TENANT_ADMIN".equals(current.role())) {
                requireAnotherAdmin(tenant, account);
            }
        }, () -> {
            long after = jdbc.queryForObject("""
                    UPDATE iam_account_tenant SET member_name=CASE WHEN ? THEN ? ELSE member_name END,
                        removed_at=CASE WHEN ? THEN now() ELSE removed_at END,
                        status=?, membership_version=membership_version + CASE WHEN status<>? THEN 1 ELSE 0 END
                    WHERE id=? AND account_id=? AND tenant_id=? AND membership_version=? AND status<>'REMOVED'
                    RETURNING membership_version
                    """, Long.class, patch.namePresent(), patch.memberName(), remove, status, status,
                    target.membership(), account, tenant, target.expected());
            if (after == target.expected()) return;
            if (remove) {
                long floor = com.iam.infrastructure.AuthorizationBaseline.interactive(jdbc);
                jdbc.update("""
                        INSERT INTO iam_authz_state(tenant_id,membership_id,product_id)
                        SELECT DISTINCT tenant_id,membership_id,product_id FROM iam_member_grant
                        WHERE tenant_id=? AND membership_id=? AND revoked_at IS NULL ON CONFLICT DO NOTHING
                        """, tenant, target.membership());
                int withdrawn = jdbc.update("""
                        UPDATE iam_member_grant SET revoked_at=clock_timestamp(),revision=revision+1
                        WHERE tenant_id=? AND membership_id=? AND revoked_at IS NULL
                        """, tenant, target.membership());
                jdbc.update("""
                        UPDATE iam_authz_state SET authz_version=authz_version+1,reauth_floor=?
                        WHERE tenant_id=? AND membership_id=?
                        """, floor, tenant, target.membership());
                if (withdrawn>0) jdbc.update("UPDATE iam_org_state SET policy_revision=policy_revision+1 WHERE tenant_id=?", tenant);
                legacyAdmins.ifPresent(admins -> admins.revokeAll(actor, target.membership(), account));
                closePendingInvitation(tenant, account);
            }
            if (remove || patch.status() == Status.DISABLED) {
                revoked.addAll(sessions.revokeMembership(target.membership(), account, tenant, remove));
            }
            var action = remove ? MembershipAudit.Change.REMOVE
                    : patch.status() == Status.DISABLED ? MembershipAudit.Change.DISABLE : MembershipAudit.Change.ENABLE;
            audit.append(actor.accountId(), tenant, target.membership(), account, action, target.expected(), after, null);
        });
        sessions.publishRevocations(revoked);
        return result;
    }

    // 迁移前直接加入的成员可能仍有旧邀请。持有租户锁期间一并终结，重新加入须使用新邀请。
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

    private List<AuthStateKey> authorizationKeys(Target target) {
        return jdbc.query("""
                SELECT product_id FROM iam_authz_state WHERE tenant_id=? AND membership_id=?
                UNION SELECT product_id FROM iam_member_grant WHERE tenant_id=? AND membership_id=?
                      AND revoked_at IS NULL ORDER BY product_id
                """, (rs,i) -> AuthStateKey.authorization(target.tenant(),target.membership(),rs.getObject(1,UUID.class)),
                target.tenant(),target.membership(),target.tenant(),target.membership());
    }

    private Locked lockForWrite(Actor actor, Target target, boolean guardedChange, boolean remove) {
        lockAndAuthorize(actor, target.tenant(), target.account(), guardedChange);
        return AuthorizationReadFailure.read(() -> {
            if (remove) {
                legacyAdmins.ifPresent(admins -> admins.lockSubscriptions(target.tenant(), target.membership()));
                jdbc.query("SELECT tenant_id FROM iam_org_state WHERE tenant_id=? FOR UPDATE", row -> {}, target.tenant());
            }
            var current = lockMemberAndVerifySession(actor, target);
            if (remove) legacyAdmins.ifPresent(admins -> admins.lockForRemoval(target.tenant(), target.membership()));
            return current;
        });
    }

    private Locked lockMemberAndVerifySession(Actor actor, Target target) {
        var current = jdbc.query("""
                SELECT m.status, iam_role, account_type='TENANT_ADMIN'
                FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                WHERE m.id=? AND account_id=? AND tenant_id=? AND m.membership_version=?
                  AND m.status<>'REMOVED' FOR UPDATE OF m
                """, (row, index) -> new Locked(row.getString(1), row.getString(2), row.getBoolean(3)),
                target.membership(), target.account(), target.tenant(), target.expected()).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.RESOURCE_CONFLICT));
        access.requireSession(actor);
        return current;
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
                            'iam:membership:' || a.account_id::text || ':' || m.tenant_id::text || ':' || m.id::text)))
                """, Boolean.class, tenantId, id));
        if (!remaining) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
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
            access.requireAdmin(actor, tenantId, guardedChange && actor.accountId().equals(target));
        });
    }

    /** 调用方须在同一事务内核实目标租户访问权及本人身份或管理权限。 */
    public Member member(UUID tenantId, UUID id) {
        return jdbc.queryForObject("""
                SELECT coalesce(member_name, display_name) AS name, phone, m.status, member_name, iam_role, joined_at
                FROM iam_account JOIN iam_account_tenant m USING(account_id) WHERE tenant_id=? AND account_id=? AND m.status<>'REMOVED'
                """, (row, index) -> new Member(id, row.getString("name"),
                row.getString("phone") == null ? null : LogSanitizer.maskPhone(row.getString("phone")),
                row.getString("status"), row.getString("member_name"), row.getString("iam_role"),
                row.getTimestamp("joined_at").toInstant().getEpochSecond()), tenantId, id);
    }
}
