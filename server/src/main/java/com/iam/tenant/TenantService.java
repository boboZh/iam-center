package com.iam.tenant;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService;
import com.iam.identity.AccountPasswordEncoder;
import com.iam.identity.AccountPasswordPolicy;
import com.iam.infrastructure.AuthStateKey;
import com.iam.token.AuthStateService;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class TenantService {
    public enum Status { ACTIVE, DISABLED }

    private final AuthStateService states;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final AccountAccessService access;
    private final TenantCodeService codes;
    private final AccountPasswordEncoder encoder;

    public TenantService(JdbcTemplate jdbc, TransactionTemplate transaction, AccountAccessService access,
                         TenantCodeService codes, AccountPasswordEncoder encoder, AuthStateService states) {
        this.states = states;
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.access = access;
        this.codes = codes;
        this.encoder = encoder;
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Tenant(UUID tenantId, String tenantCode, String tenantName, String status) {}

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Created(Tenant tenant, UUID accountId, String username, String initialPassword) {
        @Override
        public String toString() {
            return "Created[tenantId=" + tenant.tenantId() + ", accountId=" + accountId + "]";
        }
    }

    /** actorId 来自平台管理会话。禁止加入外层事务，确保调用方拿到凭证时已经提交。 */
    @Transactional(propagation = Propagation.NEVER)
    public Created create(UUID actorId, String tenantName, String tenantCode) {
        return transaction.execute(status -> {
            access.lockPlatformAdmin(actorId);
            validateName(tenantName);
            var available = codes.requireAvailable(tenantCode);
            Tenant tenant = insertTenant(available.tenantCode(), tenantName);
            String password = AccountPasswordPolicy.TENANT_ADMIN.generate();
            String hash = encoder.encode(AccountPasswordPolicy.TENANT_ADMIN, password);
            UUID accountId = insertAdmin(available.username(), hash);
            int inserted = jdbc.update("""
                    INSERT INTO iam_account_tenant(account_id, tenant_id, iam_role)
                    VALUES (?, ?, 'TENANT_ADMIN')
                    """, accountId, tenant.tenantId());
            if (inserted != 1) {
                throw new IllegalStateException("初始管理员成员关系写入失败");
            }
            initializeOrganization(tenant.tenantId());
            return new Created(tenant, accountId, available.username(), password);
        });
    }

    @Transactional
    public void rename(UUID actorId, UUID tenantId, String name) {
        access.lockPlatformAdmin(actorId);
        validateName(name);
        if (jdbc.update("UPDATE iam_tenant SET tenant_name=?, updated_at=now() WHERE tenant_id=?",
                name, tenantId) != 1) {
            throw new BusinessException(ErrorCode.NOT_FOUND);
        }
    }

    public AuthStateService.Result setStatus(UUID actorId, UUID tenantId, Status status) {
        if (tenantId == null || status == null) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        var key = new AuthStateKey("iam:tenant:" + tenantId);
        return states.change(List.of(key), () -> {
            access.lockPlatformAdmin(actorId);
            boolean exhausted = jdbc.query("""
                    SELECT status<>? AND tenant_version=9007199254740991
                    FROM iam_tenant WHERE tenant_id=? FOR UPDATE
                    """, (row, index) -> row.getBoolean(1), status.name(), tenantId).stream().findFirst()
                    .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
            if (exhausted) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
        }, () -> jdbc.update("""
                UPDATE iam_tenant SET status=?, tenant_version=tenant_version+1, updated_at=now()
                WHERE tenant_id=? AND status<>?
                """, status.name(), tenantId, status.name()));
    }

    private static void validateName(String name) {
        if (name == null || name.codePointCount(0, name.length()) > 100 || name.matches("(?U)\\s*")
                || name.indexOf(0) >= 0 || !StandardCharsets.UTF_8.newEncoder().canEncode(name)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    // 只将编码和用户名的唯一冲突映射为 409，其他数据库异常原样回滚。
    private Tenant insertTenant(String code, String name) {
        return jdbc.query("""
                INSERT INTO iam_tenant(tenant_code, tenant_name) VALUES (?, ?)
                ON CONFLICT (tenant_code) DO NOTHING RETURNING tenant_id, status
                """, (row, index) -> new Tenant(row.getObject("tenant_id", UUID.class), code, name,
                row.getString("status")), code, name).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.RESOURCE_CONFLICT));
    }

    private UUID insertAdmin(String username, String hash) {
        return jdbc.queryForList("""
                INSERT INTO iam_account(username, display_name, password_hash, account_type, must_change_password)
                VALUES (?, ?, ?, 'TENANT_ADMIN', true)
                ON CONFLICT (username) DO NOTHING RETURNING account_id
                """, UUID.class, username, username, hash).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.RESOURCE_CONFLICT));
    }

    // 新租户的状态行和根节点共用建租事务，版本从 V18 的初值起步。
    private void initializeOrganization(UUID tenantId) {
        if (jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)", tenantId) != 1) {
            throw new IllegalStateException("组织状态初始化失败");
        }
        if (jdbc.update("""
                INSERT INTO iam_org_node(tenant_id, kind, name) VALUES (?, 'HQ', '总部')
                """, tenantId) != 1) {
            throw new IllegalStateException("总部节点初始化失败");
        }
    }
}
