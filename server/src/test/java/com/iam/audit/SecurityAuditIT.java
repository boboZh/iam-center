package com.iam.audit;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.GlobalExceptionHandler;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.*;

class SecurityAuditIT extends ContainerIntegrationTest {
    @Autowired SecurityAudit audit;
    @Autowired JdbcTemplate jdbc;
    @Autowired TransactionTemplate transaction;

    @Test
    void membershipChangesRequireBusinessCommit(@Autowired MembershipAudit changes) {
        UUID actor = UUID.randomUUID();
        UUID tenant = UUID.randomUUID();
        UUID membership = UUID.randomUUID();
        UUID invitation = UUID.randomUUID();
        Runnable join = () -> changes.append(actor, tenant, membership, actor,
                MembershipAudit.Change.JOIN, null, 1, invitation);
        assertThatThrownBy(join::run).isInstanceOf(org.springframework.transaction.IllegalTransactionStateException.class);
        transaction.executeWithoutResult(tx -> {
            join.run();
            tx.setRollbackOnly();
        });
        assertThat(jdbc.queryForList("SELECT id FROM iam_audit_log WHERE membership_id=?", membership)).isEmpty();
        transaction.executeWithoutResult(tx -> join.run());
        assertThat(jdbc.queryForMap("SELECT * FROM iam_audit_log WHERE membership_id=?", membership))
                .containsEntry("subject_account_id", actor).containsEntry("target", membership.toString())
                .containsEntry("tenant_id", tenant).containsEntry("action", "MEMBERSHIP_JOIN")
                .containsEntry("summary", "invitation_id=" + invitation).containsEntry("after_version", 1L);
    }

    @Test
    void replaySurvivesOuterRollbackWithoutRawHeaders() {
        var request = new MockHttpServletRequest();
        request.addHeader("User-Agent", "Android sensitive");
        UUID actor = UUID.randomUUID();
        transaction.executeWithoutResult(status -> {
            jdbc.update("INSERT INTO iam_product(product_code, product_name) VALUES ('ROLLBACK','test')");
            audit.record(request, actor, null, "REFRESH_REPLAY", "session", false, null);
            status.setRollbackOnly();
        });
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_product WHERE product_code='ROLLBACK'",
                Integer.class)).isZero();
        assertThat(jdbc.queryForMap("SELECT * FROM iam_audit_log WHERE actor_id=?", actor))
                .containsEntry("request_id", GlobalExceptionHandler.requestId(request).toString())
                .containsEntry("device_info", "MOBILE").containsEntry("result", "FAILURE");
    }

    @Test
    void failureRetainsOnlyCode() {
        UUID actor = UUID.randomUUID();
        assertThatThrownBy(() -> audit.execute(actor, null, "BIND", "identity", () -> {
            throw BusinessException.unbound("secret");
        })).isInstanceOf(BusinessException.class);
        assertThat(jdbc.queryForObject("SELECT summary FROM iam_audit_log WHERE actor_id=?", String.class, actor))
                .isEqualTo("UNBOUND_EXTERNAL_IDENTITY");
    }
}
