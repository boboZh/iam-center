package com.iam.rbac.management;

import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.org.affiliation.MemberDirectory.View;
import com.iam.rbac.catalog.CatalogAccess;
import com.iam.rbac.catalog.CatalogAccess.Use;
import com.iam.rbac.catalog.CatalogManifest;
import com.iam.rbac.management.Changes.Change;
import com.iam.rbac.management.Changes.Create;
import com.iam.rbac.management.Changes.Delegation;
import com.iam.rbac.management.Changes.Domain;
import com.iam.rbac.management.Changes.Edit;
import com.iam.rbac.management.Changes.Key;
import com.iam.rbac.management.RoleDirectory.Detail;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Component;

import static com.iam.common.v2.CommandConflict.Code.REQUEST_CONFLICT;
import static com.iam.org.affiliation.GrantScope.IAM;
import static com.iam.org.command.NodeChange.invalid;
import static com.iam.rbac.management.RoleDirectory.denied;

@Component
class RoleChanges {
    record Plan(UUID tenant, UUID id, Change change, Detail before, Delegation previous, boolean changed) {
        boolean affectsAccess() {
            if (!changed || before == null) return false;
            if (change instanceof Edit edit) return edit.status()!=null && !edit.status().equals(before.status());
            if (change instanceof Domain next) {
                Domain old = domain(before, next.productId());
                return old == null || !old.scopeType().equals(next.scopeType())
                        || !old.permissionCodes().equals(next.permissionCodes());
            }
            return true;
        }
    }

    private final RoleDirectory roles;
    private final JdbcTemplate jdbc;
    private final CatalogAccess catalog;

    RoleChanges(RoleDirectory roles, JdbcTemplate jdbc, CatalogAccess catalog) {
        this.roles = roles;
        this.jdbc = jdbc;
        this.catalog = catalog;
    }

    Detail state(View view, UUID id) { return roles.detail(view, id); }

    Plan plan(View view, UUID id, Change change, Long expected) {
        if (!view.admin()) throw denied();
        UUID tenant = view.scope().tenantId();
        if (change instanceof Create create) {
            checkName(tenant, null, create.name());
            for (Domain d : create.domains()) validateDomain(tenant, d, null);
            return new Plan(tenant, UUID.randomUUID(), change, null, null, true);
        }
        Detail role = roles.detail(view, id);
        if (!"CUSTOM".equals(role.kind())) throw denied();
        if (expected != null && role.revision() != expected) throw new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
        Delegation previous = null;
        boolean changed;
        if (change instanceof Edit edit) {
            if (edit.name() != null) checkName(tenant, id, edit.name());
            boolean disableOnly = "DISABLED".equals(edit.status()) && (edit.name() == null || edit.name().equals(role.name()));
            for (Domain d : role.domains()) {
                if (!disableOnly && IAM.equals(d.productId()) && "SELF".equals(d.scopeType())) throw invalid();
                catalog.require(tenant, d.productId(), disableOnly ? Use.DISABLE : Use.CONFIGURE);
            }
            changed = edit.name() != null && !edit.name().equals(role.name())
                    || edit.status() != null && !edit.status().equals(role.status());
        } else if (change instanceof Domain d) {
            Domain old = domain(role, d.productId());
            if (old == null && (d.permissionCodes().isEmpty() || role.domains().size() >= 100)) throw invalid();
            validateDomain(tenant, d, old);
            if (old == null || !old.scopeType().equals(d.scopeType())) {
                if (old != null && jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM iam_member_grant WHERE tenant_id=? AND role_id=?
                          AND product_id=? AND revoked_at IS NULL)
                        """, Boolean.class, tenant, id, d.productId())) throw new CommandConflict(REQUEST_CONFLICT);
                // 双向检查，不能先配置委派再修改源或目标的策略绕过全企边界。
                if (IAM.equals(d.productId())) {
                    if (!"TENANT".equals(d.scopeType()) && jdbc.queryForObject("""
                            SELECT EXISTS (SELECT FROM iam_delegated_role x JOIN iam_role_domain t
                              ON t.tenant_id=x.tenant_id AND t.role_id=x.target_role_id AND t.product_id=x.product_id
                              WHERE x.tenant_id=? AND x.source_role_id=? AND t.scope_type='TENANT')
                            """, Boolean.class, tenant, id)) throw denied();
                } else if ("TENANT".equals(d.scopeType()) && jdbc.queryForObject("""
                        SELECT EXISTS (SELECT FROM iam_delegated_role x JOIN iam_role_domain s
                          ON s.tenant_id=x.tenant_id AND s.role_id=x.source_role_id AND s.product_id=x.source_domain
                          WHERE x.tenant_id=? AND x.target_role_id=? AND x.product_id=? AND s.scope_type<>'TENANT')
                        """, Boolean.class, tenant, id, d.productId())) throw denied();
            }
            changed = !d.equals(old);
        } else if (change instanceof Delegation delegation) {
            Domain source = domain(role, IAM);
            if (source == null || "SELF".equals(source.scopeType())) throw denied();
            previous = roles.targets(tenant, id);
            var existing = new HashSet<>(previous.assignableRoles());
            var added = delegation.assignableRoles().stream().filter(key -> !existing.contains(key)).toList();
            if (added.stream().anyMatch(key -> key.roleId().equals(id) || IAM.equals(key.productId()))) throw denied();
            validateDelegation(tenant, source, added);
            changed = !previous.equals(delegation);
        } else throw invalid();
        return new Plan(tenant, id, change, role, previous, changed);
    }

    private static Domain domain(Detail role, UUID product) {
        return role.domains().stream().filter(d -> product.equals(d.productId())).findFirst().orElse(null);
    }

    private void checkName(UUID tenant, UUID id, String name) {
        if (jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_access_role WHERE tenant_id=? AND kind='CUSTOM'
                    AND lower(name)=lower(?) AND id IS DISTINCT FROM ?::uuid)
                """, Boolean.class, tenant, name, id)) throw new CommandConflict(REQUEST_CONFLICT);
    }

    private void validateDomain(UUID tenant, Domain domain, Domain previous) {
        UUID product = domain.productId();
        // Q30 仅限制公共管理域，业务域保留本人关系。
        if (IAM.equals(product) && "SELF".equals(domain.scopeType())) throw invalid();
        var version = catalog.require(tenant, product, Use.CONFIGURE);
        // 发布新目录不会抹除历史模板来源，新选模板仍必须属于当前版本。
        boolean retained = previous != null && Objects.equals(domain.templateId(), previous.templateId());
        if (!retained && domain.templateId() != null && !jdbc.queryForObject("""
                SELECT EXISTS (SELECT FROM iam_role_template WHERE product_id=? AND template_id=? AND version=?)
                """, Boolean.class, product, domain.templateId(), version.catalog())) throw invalid();
        List<String> kinds = jdbc.queryForList("""
                SELECT scope_kind FROM iam_permission WHERE product_id=? AND status='ACTIVE'
                  AND configurable AND permission_code=ANY(?)
                """, String.class, product, new SqlArrayValue("text", domain.permissionCodes().toArray()));
        if (kinds.size() != domain.permissionCodes().size()) throw invalid();
        for (String kind : kinds) {
            if (IAM.equals(product) ? !kind.equals("DELEGATED") : !CatalogManifest.compatible(kind, domain.scopeType())) {
                throw invalid();
            }
        }
    }

    // 按请求中配对的产品与角色批量核对。未改动的存量配置可在停订期间保留或移除。
    private void validateDelegation(UUID tenant, Domain source, List<Key> added) {
        if (added.isEmpty()) return;
        jdbc.query("""
                SELECT c.product_id, p.status='ACTIVE' AND s.status='ACTIVE' AND s.starts_at<=statement_timestamp()
                          AND (s.expires_at IS NULL OR s.expires_at>statement_timestamp()) AS subscribed,
                       d.scope_type, EXISTS (
                           SELECT FROM iam_role_permission rp JOIN iam_permission perm USING(product_id,permission_code)
                           WHERE rp.tenant_id=d.tenant_id AND rp.role_id=d.role_id
                             AND rp.product_id=d.product_id AND perm.status='ACTIVE') AS enabled
                FROM unnest(?::uuid[],?::uuid[]) WITH ORDINALITY AS k(role_id,product_id,position)
                LEFT JOIN iam_permission_domain c ON c.product_id=k.product_id
                LEFT JOIN iam_product p ON p.id=c.business_product_id
                LEFT JOIN iam_tenant_subscription s ON s.product_id=p.id AND s.tenant_id=?
                LEFT JOIN iam_access_role r ON r.tenant_id=? AND r.id=k.role_id AND r.status='ACTIVE'
                LEFT JOIN iam_role_domain d ON d.tenant_id=r.tenant_id AND d.role_id=r.id AND d.product_id=k.product_id
                ORDER BY k.position
                """, rs -> {
            if (rs.getObject(1)==null) throw RoleDirectory.missing();
            if (!rs.getBoolean(2)) throw new BusinessException(ErrorCode.PRODUCT_NOT_SUBSCRIBED);
            if (!rs.getBoolean(4) || "TENANT".equals(rs.getString(3)) && !"TENANT".equals(source.scopeType())) throw denied();
        }, new SqlArrayValue("uuid",added.stream().map(Key::roleId).toArray()),
                new SqlArrayValue("uuid",added.stream().map(Key::productId).toArray()),tenant,tenant);
    }

    String assignable(UUID tenant, Key key) {
        catalog.require(tenant, key.productId(), Use.ASSIGN);
        return jdbc.query("""
                SELECT d.scope_type FROM iam_role_domain d JOIN iam_access_role r
                    ON r.tenant_id=d.tenant_id AND r.id=d.role_id
                WHERE d.tenant_id=? AND d.role_id=? AND d.product_id=? AND r.status='ACTIVE'
                  AND EXISTS (SELECT FROM iam_role_permission p JOIN iam_permission c USING(product_id,permission_code)
                    WHERE p.tenant_id=d.tenant_id AND p.role_id=d.role_id AND p.product_id=d.product_id AND c.status='ACTIVE')
                """, rs -> {
            if (!rs.next()) throw denied();
            return rs.getString(1);
        }, tenant, key.roleId(), key.productId());
    }

    Receipt apply(Plan plan) {
        UUID tenant = plan.tenant();
        UUID id = plan.id();
        if (plan.change() instanceof Create create) {
            jdbc.update("INSERT INTO iam_access_role(tenant_id,id,name,kind) VALUES (?,?,?,'CUSTOM')",
                    tenant, id, create.name());
            for (Domain d : create.domains()) saveDomain(tenant, id, d);
            return new Receipt(id, 1);
        }
        long revision = plan.before().revision();
        if (!plan.changed()) return new Receipt(id, revision);
        String name = plan.before().name();
        String status = plan.before().status();
        if (plan.change() instanceof Edit edit) {
            name = Objects.requireNonNullElse(edit.name(), name);
            status = Objects.requireNonNullElse(edit.status(), status);
        } else if (plan.change() instanceof Domain d) {
            saveDomain(tenant, id, d);
        } else if (plan.change() instanceof Delegation delegation) {
            jdbc.update("DELETE FROM iam_delegated_role WHERE tenant_id=? AND source_role_id=?", tenant, id);
            jdbc.batchUpdate("""
                    INSERT INTO iam_delegated_role(tenant_id,source_role_id,target_role_id,product_id) VALUES (?,?,?,?)
                    """, delegation.assignableRoles().stream()
                    .map(k -> new Object[]{tenant, id, k.roleId(), k.productId()}).toList());
        }
        int count = jdbc.update("""
                UPDATE iam_access_role SET revision=revision+1,name=?,status=?
                WHERE tenant_id=? AND id=? AND revision=? AND kind='CUSTOM'
                """, name, status, tenant, id, revision);
        if (count != 1) throw new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
        return new Receipt(id, revision + 1);
    }

    private void saveDomain(UUID tenant, UUID id, Domain d) {
        jdbc.update("""
                INSERT INTO iam_role_domain(tenant_id,role_id,product_id,template_id,scope_type)
                VALUES (?,?,?,?,?::iam_range_kind) ON CONFLICT(tenant_id,role_id,product_id)
                DO UPDATE SET template_id=excluded.template_id,scope_type=excluded.scope_type
                """, tenant, id, d.productId(), d.templateId(), d.scopeType());
        jdbc.update("DELETE FROM iam_role_permission WHERE tenant_id=? AND role_id=? AND product_id=?",
                tenant, id, d.productId());
        jdbc.update("""
                INSERT INTO iam_role_permission(tenant_id,role_id,product_id,permission_code) SELECT ?,?,?,unnest(?)
                """, tenant, id, d.productId(), new SqlArrayValue("text", d.permissionCodes().toArray()));
    }
}
