package com.iam.tenant;

import java.io.IOException;
import java.util.Set;
import java.util.UUID;

import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.InternalJson;
import com.iam.common.v2.CommandConflict;
import com.iam.org.query.NodeQueryService.StaleCursor;
import com.iam.rbac.runtime.RuntimeInput;
import com.iam.rbac.runtime.RuntimeQueries;
import com.iam.token.AuthStateLookup;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
public class RuntimeController {
    static final String ROOT = "/internal/iam/v2/tenants/{tenant}";
    static final Set<String> OPERATIONS = Set.of("auth-state","roles","nodes","context","check","scope",
            "filter","stores/batch","candidates","eligibility","jobs/check","directory");

    static String operation(HttpServletRequest request) {
        String path = request.getRequestURI();
        return OPERATIONS.stream().filter(op -> path.endsWith("/" + op))
                .max(java.util.Comparator.comparingInt(String::length)).orElse("");
    }

    private final MemberReadAccess access;
    private final AuthStateLookup lookup;
    private final RuntimeQueries queries;
    private final ContentNegotiationManager negotiation;
    private final JdbcTemplate jdbc;

    public RuntimeController(MemberReadAccess access, AuthStateLookup lookup, RuntimeQueries queries,
                             ContentNegotiationManager negotiation, JdbcTemplate jdbc) {
        this.access = access;
        this.lookup = lookup;
        this.queries = queries;
        this.negotiation = negotiation;
        this.jdbc = jdbc;
    }

    @PostMapping(value=ROOT + "/**", consumes=MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> read(@AuthenticationPrincipal MemberServiceIdentity.Runtime scope,
                                  HttpServletRequest request, HttpServletResponse response)
            throws IOException, org.springframework.web.HttpMediaTypeNotAcceptableException {
        if (scope == null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        if (!InternalJson.supportsUtf8(MediaType.parseMediaType(request.getContentType())))
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        InternalJson.prepareResponse(negotiation,new ServletWebRequest(request),response);
        var input = RuntimeInput.parse(request.getInputStream(),scope.operation());
        if (input.has("job_purpose") && !scope.jobs().contains(input.text("job_purpose")))
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        String product = scope.caller().productCode();
        Object result;
        if (scope.operation().equals("auth-state")) {
            var ids = jdbc.queryForList("SELECT id FROM iam_product WHERE product_code=?",UUID.class,product);
            if (ids.isEmpty()) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            result = lookup.authoritative(scope.tenant(),ids.getFirst(),product,input.id("account_id"),
                    input.id("membership_id"),input.text("client_id"),input.id("sid"));
        } else {
            var read = new MemberReadAccess.Scope(scope.tenant(),product);
            result = access.readEligibility(read, () -> queries.execute(scope.caller().serviceId(),scope.tenant(),
                    product,scope.operation(),input));
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(result);
    }

    enum CursorCode { CURSOR_STALE }

    @ExceptionHandler({CommandConflict.class,StaleCursor.class})
    ResponseEntity<ApiError> conflict(RuntimeException failure, HttpServletRequest request) {
        String code = failure instanceof CommandConflict c ? c.code().name() : CursorCode.CURSOR_STALE.name();
        return ResponseEntity.status(409).cacheControl(CacheControl.noStore()).body(new ApiError(
                code,"授权、组织或查询条件已变化，请重新读取",GlobalExceptionHandler.requestId(request),null,null));
    }
}
