package com.iam.tenant;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.audit.MembershipAudit;
import com.iam.audit.MembershipAudit.GrantChange;
import com.iam.audit.MembershipAudit.GrantDetail;
import com.iam.common.AuthorizationReadFailure;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.tenant.MemberService.Actor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
@ConditionalOnProperty(name = ProductAdminService.ENABLED, havingValue = "true")
public class ProductAdminService {
    public static final String ENABLED = "iam.legacy.product-admin-enabled";
    private static final long MAX_VERSION = 9_007_199_254_740_991L;

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Product(UUID productId, String productCode, String productName, long startsAt, Long expiresAt,
                          long adminCount) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Admin(UUID membershipId, UUID accountId, String displayName, String membershipStatus,
                        String accountStatus, long adminVersion) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Roster(UUID productId, long rosterVersion, List<Admin> items) {}
    private record Owner(UUID membership, UUID account) {}
    private record Removal(UUID product, long rosterVersion, long adminVersion) {}
    private record Subscription(long version, Instant start, Instant end) {
        void requireOpen(Instant now) {
            if (now.isBefore(start) || end != null && !now.isBefore(end)) {
                throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            }
        }
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final Clock clock;
    private final TenantAdminAccess access;
    private final MembershipAudit audit;

    ProductAdminService(JdbcTemplate jdbc, TransactionTemplate transaction, Clock clock,
                        TenantAdminAccess access, MembershipAudit audit) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.clock = clock;
        this.access = access;
        this.audit = audit;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public List<Product> products(UUID tenant) {
        return AuthorizationReadFailure.read(() -> openProducts(tenant, null));
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Roster get(UUID tenant, UUID product) {
        return AuthorizationReadFailure.read(() -> {
            if (openProducts(tenant, product).isEmpty()) throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            return roster(tenant, product);
        });
    }

    // 订阅、人数和完整名单共享快照。保护中的有效产品不能被误报为未订阅。
    private List<Product> openProducts(UUID tenant, UUID product) {
        var now = Timestamp.from(clock.instant());
        return jdbc.query("""
                SELECT p.id,p.product_code,p.product_name,s.starts_at,s.expires_at,
                    (SELECT count(*) FROM iam_product_admin g
                     WHERE g.tenant_id=s.tenant_id AND g.product_id=s.product_id AND g.revoked_at IS NULL),
                    EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN
                        ('iam:tenant:' || s.tenant_id, 'iam:entitlement:' || s.tenant_id || ':' || p.product_code)) AS guarded
                FROM iam_tenant t JOIN iam_tenant_subscription s USING(tenant_id) JOIN iam_product p ON p.id=s.product_id
                WHERE t.tenant_id=? AND (?::uuid IS NULL OR p.id=?)
                  AND t.status='ACTIVE' AND s.status='ACTIVE' AND p.status='ACTIVE'
                  AND s.starts_at<=? AND (s.expires_at IS NULL OR s.expires_at>?) ORDER BY p.product_code
                """, (row, i) -> {
            if (row.getBoolean("guarded")) throw unavailable();
            var end = row.getTimestamp(5);
            return new Product(row.getObject(1, UUID.class), row.getString(2), row.getString(3),
                    row.getTimestamp(4).toInstant().getEpochSecond(), end == null ? null : end.toInstant().getEpochSecond(),
                    row.getLong(6));
        }, tenant, product, product, now, now);
    }

    public Roster replace(Actor actor, UUID product, long expected, List<UUID> memberships) {
        if (actor == null || actor.accountId() == null || actor.tenantId() == null) {
            throw new BusinessException(ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        }
        if (product == null || expected < 1 || expected > MAX_VERSION || memberships == null
                || memberships.stream().anyMatch(java.util.Objects::isNull)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        var desired = Set.copyOf(memberships);
        if (desired.size() != memberships.size()) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        UUID tenant = actor.tenantId();
        return transaction.execute(tx -> {
            var subscription = AuthorizationReadFailure.read(() -> lockScope(actor, product, desired));
            if (subscription.version() != expected) throw conflict();
            var changes = AuthorizationReadFailure.read(() -> differences(tenant, product, expected, desired));
            accessBeforeWrite(actor, subscription);
            if (!changes.isEmpty()) {
                if (expected == MAX_VERSION) throw conflict();
                advance(tenant, List.of(new RosterUpdate(product, expected)));
                apply(actor, changes);
            }
            // 提交前再次检查窗口。写后读取失败必须回滚，不把结果不明当成可重试的只读失败。
            var result = roster(tenant, product);
            accessBeforeWrite(actor, subscription);
            return result;
        });
    }

    private void accessBeforeWrite(Actor actor, Subscription subscription) {
        AuthorizationReadFailure.check(() -> access.requireSession(actor));
        subscription.requireOpen(clock.instant());
    }

    private Subscription lockScope(Actor actor, UUID product, Set<UUID> desired) {
        UUID tenant = actor.tenantId();
        var before = owners(tenant, product, desired);
        var accounts = before.stream().map(Owner::account).collect(Collectors.toSet());
        accounts.add(actor.accountId());
        jdbc.query("SELECT account_id FROM iam_account WHERE account_id=ANY(?) ORDER BY account_id FOR SHARE",
                row -> {}, new SqlArrayValue("uuid", accounts.toArray()));
        jdbc.query("SELECT tenant_id FROM iam_tenant WHERE tenant_id=? FOR UPDATE", row -> {}, tenant);
        access.requireRosterAdmin(actor);
        jdbc.query("SELECT id FROM iam_product WHERE id=? FOR SHARE", row -> {}, product);
        var subscription = jdbc.query("""
                SELECT s.roster_version,s.starts_at,s.expires_at,
                       EXISTS (SELECT FROM iam_auth_state_guard
                               WHERE state_key='iam:entitlement:' || s.tenant_id || ':' || p.product_code) AS guarded
                FROM iam_tenant_subscription s JOIN iam_product p ON p.id=s.product_id
                WHERE s.tenant_id=? AND s.product_id=? AND p.status='ACTIVE' AND s.status='ACTIVE'
                FOR UPDATE OF s
                """, (row, i) -> {
            if (row.getBoolean("guarded")) throw unavailable();
            var end = row.getTimestamp("expires_at");
            return new Subscription(row.getLong(1), row.getTimestamp(2).toInstant(), end == null ? null : end.toInstant());
        }, tenant, product).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED));
        subscription.requireOpen(clock.instant());
        if (!owners(tenant, product, desired).equals(before)) throw conflict();
        var ids = before.stream().map(Owner::membership).toArray();
        jdbc.query("SELECT id FROM iam_account_tenant WHERE tenant_id=? AND id=ANY(?) ORDER BY id FOR UPDATE",
                row -> {}, tenant, new SqlArrayValue("uuid", ids));
        jdbc.query("""
                SELECT membership_id FROM iam_product_admin WHERE tenant_id=? AND product_id=?
                   AND membership_id=ANY(?) ORDER BY membership_id FOR UPDATE
                """, row -> {}, tenant, product, new SqlArrayValue("uuid", ids));
        return subscription;
    }

    // 只预读本企业新旧名单的并集，锁后复查，绝不追加无序账号锁。
    private List<Owner> owners(UUID tenant, UUID product, Set<UUID> desired) {
        return jdbc.query("""
                SELECT id,account_id FROM iam_account_tenant WHERE tenant_id=? AND id=ANY(?)
                UNION SELECT membership_id,account_id FROM iam_product_admin
                WHERE tenant_id=? AND product_id=? AND revoked_at IS NULL ORDER BY 1
                """, (row, i) -> new Owner(row.getObject(1, UUID.class), row.getObject(2, UUID.class)),
                tenant, new SqlArrayValue("uuid", desired.toArray()), tenant, product);
    }

    private List<GrantDetail> differences(UUID tenant, UUID product, long expected, Set<UUID> desired) {
        var missing = new HashSet<>(desired);
        var changes = new ArrayList<GrantDetail>();
        jdbc.query("""
                SELECT m.id,m.account_id,m.status,a.status,a.account_type,
                       g.admin_version,g.membership_id IS NOT NULL AND g.revoked_at IS NULL AS retained,
                       EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                         'iam:account:ver:' || m.account_id,
                         'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id)) AS guarded
                FROM iam_account_tenant m JOIN iam_account a USING(account_id)
                LEFT JOIN iam_product_admin g ON g.tenant_id=m.tenant_id AND g.product_id=? AND g.membership_id=m.id
                WHERE m.tenant_id=? AND (m.id=ANY(?) OR g.membership_id IS NOT NULL AND g.revoked_at IS NULL)
                ORDER BY m.id
                """, row -> {
            if (row.getBoolean("guarded")) throw unavailable();
            UUID id = row.getObject(1, UUID.class);
            boolean grant = missing.remove(id);
            if (!"PERSONAL".equals(row.getString(5)) || "REMOVED".equals(row.getString(3))) throw conflict();
            if (grant == row.getBoolean("retained")) return;
            if (grant && (!"ACTIVE".equals(row.getString(3)) || !"ACTIVE".equals(row.getString(4)))) throw conflict();
            long version = row.getLong("admin_version");
            if (row.wasNull()) version = 1;
            if (version == MAX_VERSION) throw conflict();
            changes.add(new GrantDetail(product, id, row.getObject(2, UUID.class), version, expected + 1,
                    grant ? GrantChange.GRANT : GrantChange.REVOKE));
        }, product, tenant, new SqlArrayValue("uuid", desired.toArray()));
        if (!missing.isEmpty()) throw conflict();
        return changes;
    }

    private Roster roster(UUID tenant, UUID product) {
        return jdbc.query("""
                SELECT s.roster_version,m.id,m.account_id,coalesce(m.member_name,a.display_name),
                       m.status,a.status,g.admin_version,
                       EXISTS (SELECT FROM iam_auth_state_guard WHERE state_key IN (
                         'iam:account:ver:' || m.account_id,
                         'iam:membership:' || m.account_id || ':' || m.tenant_id || ':' || m.id)) AS guarded
                FROM iam_tenant_subscription s
                LEFT JOIN iam_product_admin g ON s.tenant_id=g.tenant_id AND s.product_id=g.product_id AND g.revoked_at IS NULL
                LEFT JOIN iam_account_tenant m ON m.id=g.membership_id
                LEFT JOIN iam_account a ON a.account_id=m.account_id
                WHERE s.tenant_id=? AND s.product_id=? ORDER BY m.id
                """, rows -> {
            if (!rows.next()) throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            long version = rows.getLong(1);
            var items = new ArrayList<Admin>();
            do {
                if (rows.getBoolean("guarded")) throw unavailable();
                if (rows.getObject(2) != null) {
                    items.add(new Admin(rows.getObject(2, UUID.class), rows.getObject(3, UUID.class),
                            rows.getString(4), rows.getString(5), rows.getString(6), rows.getLong(7)));
                }
            } while (rows.next());
            return new Roster(product, version, List.copyOf(items));
        }, tenant, product);
    }

    // MemberService 已持有租户锁。任何订阅状态都不影响联撤，按产品顺序先锁订阅再锁关系、授权。
    void lockSubscriptions(UUID tenant, UUID membership) {
        jdbc.query("""
                SELECT s.product_id FROM iam_tenant_subscription s JOIN iam_product_admin g USING(tenant_id,product_id)
                WHERE g.tenant_id=? AND g.membership_id=? AND g.revoked_at IS NULL
                ORDER BY s.product_id FOR UPDATE OF s
                """, row -> {}, tenant, membership);
    }

    List<Removal> lockForRemoval(UUID tenant, UUID membership) {
        return jdbc.query("""
                SELECT product_id, roster_version, admin_version
                FROM iam_product_admin g JOIN iam_tenant_subscription s USING(tenant_id,product_id)
                WHERE tenant_id=? AND membership_id=? AND revoked_at IS NULL
                ORDER BY product_id FOR UPDATE OF g
                """, (row, i) -> {
            if (row.getLong(2) == MAX_VERSION || row.getLong(3) == MAX_VERSION) throw conflict();
            return new Removal(row.getObject(1, UUID.class), row.getLong(2), row.getLong(3));
        }, tenant, membership);
    }

    void revokeAll(Actor actor, UUID membership, UUID account) {
        var removals = lockForRemoval(actor.tenantId(), membership);
        if (removals.isEmpty()) return;
        var versions = new ArrayList<RosterUpdate>();
        var changes = new ArrayList<GrantDetail>();
        for (var grant : removals) {
            versions.add(new RosterUpdate(grant.product(), grant.rosterVersion()));
            changes.add(new GrantDetail(grant.product(), membership, account, grant.adminVersion(),
                    grant.rosterVersion() + 1, GrantChange.REMOVE));
        }
        advance(actor.tenantId(), versions);
        apply(actor, changes);
    }

    private record RosterUpdate(UUID product, long expected) {}

    private void advance(UUID tenant, List<RosterUpdate> versions) {
        var parameters = versions.stream()
                .map(v -> new Object[]{tenant, v.product(), v.expected()}).toList();
        updateEach("""
                UPDATE iam_tenant_subscription SET roster_version=roster_version+1
                WHERE tenant_id=? AND product_id=? AND roster_version=?
                """, parameters);
    }

    private void apply(Actor actor, List<GrantDetail> changes) {
        var now = Timestamp.from(clock.instant());
        var grants = new ArrayList<Object[]>();
        var revocations = new ArrayList<Object[]>();
        for (var row : changes) {
            if (row.action() == GrantChange.GRANT) {
                grants.add(new Object[]{actor.tenantId(), row.product(), row.membership(), row.account(),
                        now, actor.accountId(), row.before()});
            } else {
                revocations.add(new Object[]{now, actor.accountId(), actor.tenantId(), row.product(),
                        row.membership(), row.account(), row.before()});
            }
        }
        updateEach("""
                INSERT INTO iam_product_admin AS g(tenant_id,product_id,membership_id,account_id,
                                                   admin_version,granted_at,granted_by)
                SELECT ?,?,?,?,2,?,?
                ON CONFLICT (tenant_id,product_id,membership_id) DO UPDATE
                  SET admin_version=g.admin_version+1, granted_at=excluded.granted_at,
                      granted_by=excluded.granted_by, revoked_at=NULL, revoked_by=NULL
                WHERE g.revoked_at IS NOT NULL AND g.admin_version=? AND g.account_id=excluded.account_id
                """, grants);
        updateEach("""
                UPDATE iam_product_admin SET admin_version=admin_version+1,
                    revoked_at=greatest(granted_at,?), revoked_by=?
                WHERE tenant_id=? AND product_id=? AND membership_id=? AND account_id=?
                  AND revoked_at IS NULL AND admin_version=?
                """, revocations);
        audit.productAdmins(actor.accountId(), actor.tenantId(), changes);
    }

    // 批处理仍须逐项核实预期版本命中，任何一项未写入都回滚整个事务。
    private void updateEach(String sql, List<Object[]> parameters) {
        if (parameters.isEmpty()) return;
        int[] counts = jdbc.batchUpdate(sql, parameters);
        if (counts.length != parameters.size()) throw conflict();
        for (int count : counts) {
            if (count != 1) throw conflict();
        }
    }

    private static BusinessException conflict() {
        return new BusinessException(ErrorCode.RESOURCE_CONFLICT);
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
