package com.iam.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import com.iam.common.GlobalExceptionHandler;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** 成员实际变化与业务写入同事务。请求成功、失败和拒绝仍由 SecurityAudit 独立记录。 */
@Service
public class MembershipAudit {
    public enum Change { JOIN, DISABLE, ENABLE, REMOVE }

    private final JdbcTemplate jdbc;

    public MembershipAudit(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void append(UUID actor, UUID tenant, UUID membership, UUID account, Change change,
                       Long beforeVersion, long afterVersion, UUID invitation) {
        String summary = invitation == null ? null : "invitation_id=" + invitation;
        if (change == Change.REMOVE) {
            requireInserted(jdbc.update("""
                    INSERT INTO iam_audit_log(request_id,actor_id,tenant_id,action,target,result,membership_id,
                            subject_account_id,before_version,after_version,before_state,after_state,affected_summary)
                    SELECT ?,?,?,'MEMBERSHIP_REMOVE',?,'SUCCESS',?,?,?,?,
                           jsonb_build_object('membership_version',?::bigint),
                           jsonb_build_object('membership_version',?::bigint,'status','REMOVED'),
                           jsonb_build_object('affected_members',1,'affected_domains',count(*),
                               'product_ids',coalesce(jsonb_agg(product_id ORDER BY product_id),'[]'::jsonb))
                    FROM iam_authz_state WHERE tenant_id=? AND membership_id=?
                    """,requestId().toString(),actor,tenant,membership.toString(),membership,account,beforeVersion,afterVersion,
                    beforeVersion,afterVersion,tenant,membership));
            return;
        }
        int rows = jdbc.update(INSERT, requestId().toString(), actor, tenant, "MEMBERSHIP_" + change.name(),
                membership.toString(), summary, membership, account, null, beforeVersion, afterVersion);
        requireInserted(rows);
    }

    public enum GrantChange { GRANT, REVOKE, REMOVE }
    public record GrantDetail(UUID product, UUID membership, UUID account, long before,
                              long rosterVersion, GrantChange action) {}

    @Transactional(propagation = Propagation.MANDATORY)
    public void productAdmins(UUID actor, UUID tenant, List<GrantDetail> changes) {
        String request = requestId().toString();
        var parameters = new ArrayList<Object[]>(changes.size());
        for (var row : changes) {
            String action = row.action() == GrantChange.GRANT ? "PRODUCT_ADMIN_GRANT" : "PRODUCT_ADMIN_REVOKE";
            String summary = "roster_version=" + row.rosterVersion() + ",reason=" + row.action();
            parameters.add(new Object[]{request, actor, tenant, action, row.membership().toString(), summary,
                    row.membership(), row.account(), row.product(), row.before(), row.before() + 1});
        }
        int[] counts = jdbc.batchUpdate(INSERT, parameters);
        if (counts.length != changes.size()) throw new IllegalStateException("Incomplete grant audit");
        for (int count : counts) requireInserted(count);
    }

    private UUID requestId() {
        var request = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest() : null;
        return request == null ? UUID.randomUUID() : GlobalExceptionHandler.requestId(request);
    }

    // INSERT SELECT 保留每条明细的影响行数，避免驱动把多条 VALUES 重写成一次插入。
    private static final String INSERT = """
            INSERT INTO iam_audit_log(request_id,actor_id,tenant_id,action,target,result,summary,
                                      membership_id,subject_account_id,product_id,before_version,after_version)
            SELECT ?,?,?,?,?,'SUCCESS',?,?,?,?,?,?
            """;

    private static void requireInserted(int rows) {
        if (rows != 1) throw new IllegalStateException("Missing membership audit");
    }
}
