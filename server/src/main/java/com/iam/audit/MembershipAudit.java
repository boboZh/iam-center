package com.iam.audit;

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
        var request = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest() : null;
        UUID requestId = request == null ? UUID.randomUUID() : GlobalExceptionHandler.requestId(request);
        String summary = invitation == null ? null : "invitation_id=" + invitation;
        int rows = jdbc.update("""
                INSERT INTO iam_audit_log(request_id,actor_id,tenant_id,action,target,result,summary,
                                          membership_id,subject_account_id,before_version,after_version)
                VALUES (?,?,?,?,?,'SUCCESS',?,?,?,?,?)
                """, requestId.toString(), actor, tenant, "MEMBERSHIP_" + change.name(), membership.toString(),
                summary, membership, account, beforeVersion, afterVersion);
        if (rows != 1) {
            throw new IllegalStateException("Missing membership audit");
        }
    }
}
