package com.iam.admin.org;

import java.io.IOException;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Actor;
import com.iam.audit.v2.CommandAudit.Request;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.InternalJson;
import com.iam.common.LogSanitizer.CommandFailure;
import com.iam.common.v2.CommandConflict;
import com.iam.org.affiliation.AffiliationService;
import com.iam.org.affiliation.Affiliations;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.affiliation.MemberDirectory.Filter;
import com.iam.org.affiliation.MemberDirectory.Session;
import com.iam.org.query.NodeQueryService.Result;
import com.iam.org.query.NodeQueryService.StaleCursor;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.Globals;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

import static com.iam.org.command.NodeChange.id;
import static com.iam.org.command.NodeChange.invalid;

@RestController
@ConditionalOnBean(MemberAccessController.Access.class)
@RequestMapping(value = "/api/v2/tenants/{tenant_id}/members", produces = MediaType.APPLICATION_JSON_VALUE)
public class MemberAccessController {
    // M2 管理工作区提供唯一实现。验证 Cookie、Origin、上下文、写请求 CSRF；
    // 返回的 Workspace 在事务内复核当前单条授权，不接受客户端指定的身份和范围。
    @FunctionalInterface
    public interface Access {
        Session authenticate(HttpServletRequest request, String contextVersion, String csrf);
    }

    private static final Logger LOG = LoggerFactory.getLogger(MemberAccessController.class);
    private static final Set<String> PARAMETERS = Set.of("query", "status", "node_id", "role_id", "limit", "cursor");
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private final Access access;
    private final MemberDirectory directory;
    private final AffiliationService affiliations;
    private final CommandAudit audit;
    private final ContentNegotiationManager negotiation;

    public MemberAccessController(Access access, MemberDirectory directory, AffiliationService affiliations,
                                  CommandAudit audit, ContentNegotiationManager negotiation) {
        this.access = access;
        this.directory = directory;
        this.affiliations = affiliations;
        this.audit = audit;
        this.negotiation = negotiation;
    }

    @GetMapping
    public ResponseEntity<MemberDirectory.Page> list(@PathVariable("tenant_id") String tenant, HttpServletRequest http) {
        parameters(http, PARAMETERS);
        String query = http.getParameter("query");
        String status = http.getParameter("status");
        String limit = http.getParameter("limit");
        String cursor = http.getParameter("cursor");
        if (query != null && (query.codePointCount(0, query.length()) > 100 || query.indexOf(0) >= 0
                || query.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85))
                || status != null && !"ACTIVE".equals(status) && !"DISABLED".equals(status)
                || limit != null && !limit.matches("[1-9][0-9]?|100")) throw invalid();
        var filter = new Filter(query, optionalId(http.getParameter("node_id")), optionalId(http.getParameter("role_id")),
                status, limit == null ? 30 : Integer.parseInt(limit));
        return success(directory.list(session(access, http, tenant, false), filter, cursor));
    }

    @GetMapping("/{membership_id}/access")
    public ResponseEntity<MemberDirectory.Detail> detail(@PathVariable("tenant_id") String tenant,
            @PathVariable("membership_id") String member, HttpServletRequest http) {
        parameters(http, Set.of());
        return success(directory.detail(session(access, http, tenant, false), id(member)));
    }

    @PutMapping(value = "/{membership_id}/affiliations", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> replace(@PathVariable("tenant_id") String tenant,
            @PathVariable("membership_id") String member, HttpServletRequest http, HttpServletResponse response) {
        UUID requestId = GlobalExceptionHandler.requestId(http);
        Actor actor = new Actor(null, null, InternalJson.parseId(tenant));
        UUID target = InternalJson.parseId(member);
        try {
            UUID tenantId = id(tenant);
            String version = header(http, "X-Context-Version");
            Session session = authenticate(access, http, version, true);
            actor = session.workspace().actor();
            checkWorkspace(session, tenantId, version);
            if (target == null) throw invalid();
            Long policy = policy(http);
            var change = Affiliations.parse(body(http, response, negotiation));
            return success(affiliations.replace(session, target, change, policy, requestId));
        } catch (RuntimeException failure) {
            String reason = failure instanceof BusinessException error ? error.code().name()
                    : failure instanceof CommandConflict conflict ? conflict.code().name() : "INTERNAL_ERROR";
            try {
                audit.failure(new Request(requestId, actor, AffiliationService.ASSIGN, target, null), reason);
            } catch (RuntimeException unavailable) {
                LOG.error("{}", CommandFailure.affiliationAuditUnavailable(http, reason));
            }
            if (failure instanceof BusinessException || failure instanceof CommandConflict) throw failure;
            LOG.error("{}", CommandFailure.affiliationWriteFailed(http));
            return ResponseEntity.internalServerError().cacheControl(CacheControl.noStore())
                    .body(new ApiError("INTERNAL_ERROR", "操作结果未确认，请先核实状态", requestId, null, null));
        }
    }

    static Session session(Access access, HttpServletRequest http, String tenant, boolean write) {
        UUID tenantId = id(tenant);
        String version = header(http, "X-Context-Version");
        Session session = authenticate(access, http, version, write);
        checkWorkspace(session, tenantId, version);
        return session;
    }

    private static Session authenticate(Access access, HttpServletRequest http, String version, boolean write) {
        String csrf = write ? header(http, "X-CSRF-Token") : null;
        if (!version.matches("[1-9][0-9]{0,18}") || write && csrf.length() > 512) throw invalid();
        return access.authenticate(http, version, csrf);
    }

    private static void checkWorkspace(Session session, UUID tenantId, String version) {
        var workspace = session.workspace();
        if (!tenantId.equals(workspace.actor().tenantId())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        if (!version.equals(workspace.contextVersion())) throw new CommandConflict(CommandConflict.Code.ROLE_CONTEXT_CHANGED);
    }

    static JsonNode body(HttpServletRequest http, HttpServletResponse response, ContentNegotiationManager negotiation) {
        parameters(http, Set.of());
        if (!InternalJson.supportsUtf8(MediaType.parseMediaType(http.getContentType()))) throw invalid();
        try (var reader = InternalJson.utf8Body(http.getInputStream())) {
            InternalJson.prepareResponse(negotiation, new ServletWebRequest(http), response);
            JsonNode value = JSON.readTree(reader);
            if (value == null || !value.isObject()) throw invalid();
            return value;
        } catch (IOException | HttpMediaTypeNotAcceptableException malformed) {
            throw invalid();
        }
    }

    private static Long policy(HttpServletRequest http) {
        if (http.getHeader("X-Policy-Revision") == null) return null;
        String raw = header(http, "X-Policy-Revision");
        if (!raw.matches("[1-9][0-9]{0,15}")) throw invalid();
        long revision = Long.parseLong(raw);
        if (revision > 9_007_199_254_740_991L) throw invalid();
        return revision;
    }

    private static String header(HttpServletRequest http, String key) {
        var values = http.getHeaders(key);
        if (!values.hasMoreElements()) throw invalid();
        String value = values.nextElement();
        if (value.isBlank() || values.hasMoreElements()) throw invalid();
        return value;
    }

    private static UUID optionalId(String value) {
        return value == null ? null : id(value);
    }

    private static void parameters(HttpServletRequest http, Set<String> allowed) {
        http.getParameterMap().forEach((name, values) -> {
            // 只检查参数名和个数。各字段分别校验内容，空游标也应走游标失效处理。
            if (!allowed.contains(name) || values.length != 1) throw invalid();
        });
        if (Boolean.TRUE.equals(http.getAttribute(Globals.PARAMETER_PARSE_FAILED_ATTR))
                || "GET".equals(http.getMethod()) && (http.getContentLengthLong() > 0
                || http.getHeader("Transfer-Encoding") != null)) throw invalid();
    }

    static <T> ResponseEntity<T> success(Result<T> result) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON)
                .header("X-Policy-Revision", Long.toString(result.policyRevision())).body(result.body());
    }

    @ExceptionHandler({CommandConflict.class, StaleCursor.class})
    ResponseEntity<ApiError> conflict(RuntimeException failure, HttpServletRequest request) {
        return conflictResponse(failure, request);
    }

    static ResponseEntity<ApiError> conflictResponse(RuntimeException failure, HttpServletRequest request) {
        String code = failure instanceof CommandConflict conflict ? conflict.code().name() : "CURSOR_STALE";
        return ResponseEntity.status(409).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON)
                .body(new ApiError(code, "请求已过期，请重新读取", GlobalExceptionHandler.requestId(request), null, null));
    }
}
