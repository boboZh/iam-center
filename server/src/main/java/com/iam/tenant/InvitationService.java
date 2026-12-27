package com.iam.tenant;

import java.security.SecureRandom;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.iam.common.BrowserOrigin;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.LogSanitizer;
import com.iam.common.SessionDigest;
import com.iam.tenant.MemberService.Actor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class InvitationService {
    private final InvitationPolicy policy;
    private final MemberService members;
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final String origin;
    private final SecureRandom random = new SecureRandom();

    public InvitationService(InvitationPolicy policy, MemberService members, JdbcTemplate jdbc,
                             Clock clock, @Value("${iam.issuer:}") String issuer) {
        this.policy = policy;
        this.members = members;
        this.jdbc = jdbc;
        this.clock = clock;
        this.origin = BrowserOrigin.from(issuer);
    }

    public enum Status { PENDING, ACCEPTED, EXPIRED, REVOKED }
    public record Record(UUID invitation_id, UUID tenant_id, String phone_masked, String member_name,
                         List<UUID> target_product_ids, UUID inviter_account_id, Status status, long created_at,
                         long expires_at, Long accepted_at, Long revoked_at) {}
    public record Link(Record invitation, String invitation_url) {
        @Override public String toString() { return "InvitationLink[" + invitation.invitation_id() + "]"; }
    }

    @Transactional
    public Link create(Actor actor, UUID tenant, String phone, String name, List<UUID> products) {
        String normalized = policy.validate(actor, tenant, phone, name, products);
        return issue(actor, tenant, normalized, name, products);
    }

    @Transactional
    public void revoke(Actor actor, UUID tenant, UUID id) {
        members.lockInvitationAdmin(actor, tenant);
        lockPending(tenant, id);
        cancel(tenant, id);
    }

    @Transactional
    public Link resend(Actor actor, UUID tenant, UUID id) {
        members.lockInvitationAdmin(actor, tenant);
        var old = lockPending(tenant, id);
        policy.validate(actor, tenant, old.phone(), old.name(), old.products());
        cancel(tenant, id);
        return issue(actor, tenant, old.phone(), old.name(), old.products());
    }

    private record Target(String phone, String name, List<UUID> products) {
        @Override public String toString() { return "Target[REDACTED]"; }
    }

    private Target lockPending(UUID tenant, UUID id) {
        return jdbc.query("""
                SELECT phone,member_name,status,expires_at,
                       ARRAY(SELECT product_id FROM iam_invitation_product
                             WHERE invitation_id=i.invitation_id ORDER BY position) AS target_product_ids
                FROM iam_tenant_invitation i
                WHERE tenant_id=? AND invitation_id=? FOR UPDATE
                """, (row, i) -> {
            if (!"PENDING".equals(row.getString("status"))
                    || !clock.instant().isBefore(row.getTimestamp("expires_at").toInstant())) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            return new Target(row.getString(1), row.getString(2), productIds(row));
        }, tenant, id).stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
    }

    private void cancel(UUID tenant, UUID id) {
        var now = Timestamp.from(clock.instant());
        if (jdbc.update("""
                UPDATE iam_tenant_invitation SET status='REVOKED',revoked_at=?,updated_at=?
                WHERE tenant_id=? AND invitation_id=? AND status='PENDING' AND expires_at>?
                """, now, now, tenant, id, now) != 1) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
    }

    private Link issue(Actor actor, UUID tenant, String phone, String name, List<UUID> products) {
        if (origin == null) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        var now = clock.instant();
        // 发起方已经持有租户锁。先释放过期行占用的部分唯一索引，再由索引裁决重复提交。
        jdbc.update("""
                UPDATE iam_tenant_invitation SET status='EXPIRED', updated_at=?
                WHERE tenant_id=? AND phone=? AND status='PENDING' AND expires_at<=?
                """, Timestamp.from(now), tenant, phone, Timestamp.from(now));
        var issuedAt = now.truncatedTo(ChronoUnit.SECONDS);
        var record = jdbc.query("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,member_name,inviter_account_id,
                    token_hash,created_at,updated_at,expires_at)
                VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING RETURNING *,status AS effective_status
                """, (row, index) -> record(row, products), tenant, phone, name, actor.accountId(), SessionDigest.hash(token),
                Timestamp.from(issuedAt), Timestamp.from(issuedAt), Timestamp.from(issuedAt.plus(Duration.ofDays(7))))
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.RESOURCE_CONFLICT));
        if (!products.isEmpty()) {
            jdbc.update("""
                    INSERT INTO iam_invitation_product(invitation_id,product_id,position)
                    SELECT ?, product_id, ord FROM unnest(?::uuid[]) WITH ORDINALITY AS targets(product_id,ord)
                    """, record.invitation_id(), new SqlArrayValue("uuid", products.toArray()));
        }
        return new Link(record, origin + "/invite#invitation_token=" + token);
    }

    public static Record read(ResultSet row, int index) throws SQLException {
        return record(row, productIds(row));
    }

    private static List<UUID> productIds(ResultSet row) throws SQLException {
        return List.of((UUID[]) row.getArray("target_product_ids").getArray());
    }

    private static Record record(ResultSet row, List<UUID> products) throws SQLException {
        return new Record(row.getObject("invitation_id", UUID.class), row.getObject("tenant_id", UUID.class),
                LogSanitizer.maskPhone(row.getString("phone")), row.getString("member_name"),
                products, row.getObject("inviter_account_id", UUID.class),
                Status.valueOf(row.getString("effective_status")), seconds(row, "created_at"), seconds(row, "expires_at"),
                seconds(row, "accepted_at"), seconds(row, "revoked_at"));
    }

    private static Long seconds(ResultSet row, String field) throws SQLException {
        Timestamp time = row.getTimestamp(field);
        return time == null ? null : time.toInstant().getEpochSecond();
    }
}
