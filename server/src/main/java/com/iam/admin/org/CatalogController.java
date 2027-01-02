package com.iam.admin.org;

import java.util.Set;
import java.util.UUID;

import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.org.query.NodeQueryService.StaleCursor;
import com.iam.rbac.catalog.CatalogDirectory;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import static com.iam.org.command.NodeChange.id;
import static com.iam.org.command.NodeChange.invalid;

@RestController
public class CatalogController {
    // 工作区在查询事务内核验角色、role.read 和可见产品。
    public interface Access {
        CatalogDirectory.Scope requireRead(HttpServletRequest request, UUID tenant, String context, UUID product);
    }

    private final Access access;
    private final CatalogDirectory directory;

    public CatalogController(Access access, CatalogDirectory directory) {
        this.access = access;
        this.directory = directory;
    }

    @GetMapping("/api/v2/tenants/{tenant_id}/products/{product_id}/{kind:permissions|templates}")
    public ResponseEntity<CatalogDirectory.Page> list(@PathVariable("tenant_id") String tenantId,
            @PathVariable("product_id") String productId, @PathVariable("kind") String kind, HttpServletRequest request) {
        UUID tenant = id(tenantId);
        UUID product = id(productId);
        MemberAccessController.parameters(request, Set.of("limit", "cursor"));
        String context = MemberAccessController.header(request, "X-Context-Version");
        String limit = request.getParameter("limit");
        if (!context.matches("[1-9][0-9]{0,18}") || limit != null && !limit.matches("[1-9][0-9]?|100")) throw invalid();
        return MemberAccessController.success(directory.list(() -> {
            var scope = access.requireRead(request, tenant, context, product);
            if (!tenant.equals(scope.tenantId())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            if (!context.equals(scope.contextVersion())) throw new CommandConflict(CommandConflict.Code.ROLE_CONTEXT_CHANGED);
            return scope;
        }, product, "templates".equals(kind), limit == null ? 30 : Integer.parseInt(limit), request.getParameter("cursor")));
    }

    @ExceptionHandler({CommandConflict.class, StaleCursor.class})
    ResponseEntity<ApiError> conflict(RuntimeException failure, HttpServletRequest request) {
        return MemberAccessController.conflictResponse(failure, request);
    }
}
