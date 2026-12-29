package com.iam.org;

import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class OrganizationInitializer {
    private final JdbcTemplate jdbc;

    public OrganizationInitializer(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Only the tenant creation transaction may initialize the root and its version counters. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void createRoot(UUID tenantId) {
        if (jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", tenantId) != 1
                || jdbc.update("INSERT INTO iam_org_node(tenant_id,kind,name) VALUES (?, 'HQ', '总部')",
                        tenantId) != 1) {
            throw new IllegalStateException("租户组织初始化失败");
        }
    }
}
