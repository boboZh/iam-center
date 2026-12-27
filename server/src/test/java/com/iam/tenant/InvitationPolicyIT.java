package com.iam.tenant;

import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class InvitationPolicyIT extends ContainerIntegrationTest {
    @Autowired InvitationPolicy policy;
    @Autowired TenantService tenants;
    @Autowired JdbcTemplate jdbc;
    @Autowired TransactionTemplate tx;

    @Test
    void validatesBeforeAnyWrite() {
        UUID platform = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        var created = tenants.create(platform, "invite", "invite");
        UUID tenant = created.tenant().tenantId();
        var admin = new MemberService.Actor(created.accountId(), tenant);
        String phone = " +86 138 0000 1234 ";
        denied(() -> policy.validate(admin, tenant, phone, null, List.of()), ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        jdbc.update("UPDATE iam_account SET must_change_password=false WHERE account_id=?", admin.accountId());
        denied(() -> policy.validate(admin, UUID.randomUUID(), phone, null, List.of()), ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        denied(() -> policy.validate(new MemberService.Actor(platform, tenant), tenant, phone, null, List.of()),
                ErrorCode.FORBIDDEN_ADMIN_SCOPE);
        denied(() -> policy.validate(admin, tenant, "123", null, List.of()), ErrorCode.INVALID_REQUEST);
        denied(() -> policy.validate(admin, tenant, phone, "  ", List.of()), ErrorCode.INVALID_REQUEST);
        tx.executeWithoutResult(s -> assertThat(policy.validate(admin, tenant, phone, null, List.of())).isEqualTo("13800001234"));
        UUID product = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES ('INV','INV') RETURNING id", UUID.class);
        Runnable validate = () -> policy.validate(admin, tenant, phone, "Li", List.of(product));
        denied(validate, ErrorCode.PRODUCT_NOT_SUBSCRIBED);
        jdbc.update("""
                INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,now()+interval '1 day')
                """, tenant, product);
        denied(validate, ErrorCode.PRODUCT_NOT_SUBSCRIBED);
        jdbc.update("UPDATE iam_tenant_subscription SET starts_at=now()-interval '1 day' WHERE tenant_id=?", tenant);
        tx.executeWithoutResult(s -> validate.run());
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        denied(validate, ErrorCode.PRODUCT_NOT_SUBSCRIBED);
        jdbc.update("UPDATE iam_product SET status='ACTIVE' WHERE id=?", product);
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=now() WHERE tenant_id=?", tenant);
        denied(validate, ErrorCode.PRODUCT_NOT_SUBSCRIBED);
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone='13800001234'")).isEmpty();
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account_tenant WHERE tenant_id=?", tenant)).hasSize(1);
        assertThat(jdbc.queryForList("SELECT invitation_id FROM iam_tenant_invitation")).isEmpty();
    }

    private void denied(Runnable work, ErrorCode code) {
        assertThatThrownBy(() -> tx.executeWithoutResult(s -> work.run()))
                .isInstanceOfSatisfying(BusinessException.class, e -> assertThat(e.code()).isEqualTo(code));
    }
}
