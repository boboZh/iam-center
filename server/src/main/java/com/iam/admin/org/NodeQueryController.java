package com.iam.admin.org;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.InternalJson;
import com.iam.org.query.NodeQueryService;
import com.iam.org.query.NodeQueryService.Filter;
import com.iam.org.query.NodeQueryService.Node;
import com.iam.org.query.NodeQueryService.Page;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.org.query.NodeQueryService.Scope;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@ConditionalOnBean(OrgReadAccess.class)
@RequestMapping("/api/v2/tenants/{tenant_id}/nodes")
public class NodeQueryController {
    private static final JsonFactory JSON = new JsonFactory();
    private static final Set<String> PARAMETERS = Set.of("parent_id", "query", "kind", "status", "limit", "cursor");
    private static final Set<String> KINDS = Set.of("HQ", "REGION", "AREA", "DEPARTMENT", "STORE");
    private static final Set<String> STATUSES = Set.of("ACTIVE", "DISABLED", "ARCHIVED");

    private final OrgReadAccess access;
    private final NodeQueryService nodes;

    public NodeQueryController(OrgReadAccess access, NodeQueryService nodes) {
        this.access = access;
        this.nodes = nodes;
    }

    @GetMapping
    public ResponseEntity<Page> list(@PathVariable("tenant_id") String tenant, HttpServletRequest request) {
        request.getParameterMap().forEach((key, values) -> {
            if (!PARAMETERS.contains(key) || values.length != 1) throw invalid();
        });
        String parent = request.getParameter("parent_id");
        String query = request.getParameter("query");
        String kind = request.getParameter("kind");
        String status = request.getParameter("status");
        String limit = request.getParameter("limit");
        String cursor = request.getParameter("cursor");
        if (query != null && (query.indexOf(0) >= 0 || query.codePointCount(0, query.length()) > 100
                || query.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85))
                || kind != null && !KINDS.contains(kind)
                || status != null && !STATUSES.contains(status)
                || limit != null && !limit.matches("[1-9][0-9]?|100")
                || cursor != null && (cursor.isBlank() || cursor.length() > 2048)) throw invalid();
        var filter = new Filter(parent == null ? null : id(parent), query, kind, status,
                limit == null ? 30 : Integer.parseInt(limit));
        return success(nodes.list(authorize(request, tenant, false), filter, cursor));
    }

    @GetMapping("/{node_id}")
    public ResponseEntity<Node> get(@PathVariable("tenant_id") String tenant, @PathVariable("node_id") String node,
                                    HttpServletRequest request) {
        if (!request.getParameterMap().isEmpty()) throw invalid();
        return success(nodes.get(authorize(request, tenant, false), id(node)));
    }

    @PostMapping(value = "/batch", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Page> batch(@PathVariable("tenant_id") String tenant, HttpServletRequest request) {
        if (!request.getParameterMap().isEmpty()
                || !InternalJson.supportsUtf8(MediaType.parseMediaType(request.getContentType()))) throw invalid();
        return success(nodes.batch(authorize(request, tenant, true), readIds(request)));
    }

    private Supplier<Scope> authorize(HttpServletRequest request, String tenant, boolean post) {
        UUID tenantId = id(tenant);
        String version = header(request, "X-Context-Version");
        String csrf = post ? header(request, "X-CSRF-Token") : null;
        if (!version.matches("[1-9][0-9]{0,18}") || (post && csrf.length() > 512)) throw invalid();
        return () -> {
            Scope scope = access.requireRead(request, tenantId, version, csrf);
            if (!tenantId.equals(scope.tenantId())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            if (!version.equals(scope.contextVersion())) throw new ContextChanged();
            return scope;
        };
    }

    private static String header(HttpServletRequest request, String name) {
        var values = request.getHeaders(name);
        if (!values.hasMoreElements()) throw invalid();
        String value = values.nextElement();
        if (value.isBlank() || values.hasMoreElements()) throw invalid();
        return value;
    }

    private static List<UUID> readIds(HttpServletRequest request) {
        try (var reader = InternalJson.utf8Body(request.getInputStream());
             var input = JSON.createParser(reader)) {
            if (input.nextToken() != JsonToken.START_OBJECT || !"node_ids".equals(input.nextFieldName())
                    || input.nextToken() != JsonToken.START_ARRAY) throw invalid();
            var ids = new LinkedHashSet<UUID>();
            while (input.nextToken() != JsonToken.END_ARRAY) {
                if (input.currentToken() != JsonToken.VALUE_STRING || ids.size() >= 200
                        || !ids.add(id(input.getText()))) throw invalid();
            }
            if (ids.isEmpty() || input.nextToken() != JsonToken.END_OBJECT || input.nextToken() != null) throw invalid();
            return List.copyOf(ids);
        } catch (IOException invalidBody) {
            throw invalid();
        }
    }

    private static UUID id(String raw) {
        UUID value = InternalJson.parseId(raw);
        if (value == null) throw invalid();
        return value;
    }

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_REQUEST);
    }

    private static <T> ResponseEntity<T> success(Result<T> result) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header("X-Policy-Revision", Long.toString(result.policyRevision())).body(result.body());
    }

    private static final class ContextChanged extends RuntimeException {}

    @ExceptionHandler({NodeQueryService.StaleCursor.class, ContextChanged.class})
    ResponseEntity<ApiError> conflict(RuntimeException failure, HttpServletRequest request) {
        boolean stale = failure instanceof NodeQueryService.StaleCursor;
        return ResponseEntity.status(409).cacheControl(CacheControl.noStore()).body(new ApiError(
                stale ? "CURSOR_STALE" : "ROLE_CONTEXT_CHANGED",
                stale ? "分页已失效，请重新查询" : "工作区已变更，请重新读取上下文",
                GlobalExceptionHandler.requestId(request), null, null));
    }
}
