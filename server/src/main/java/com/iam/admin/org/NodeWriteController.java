package com.iam.admin.org;

import java.io.IOException;
import java.util.UUID;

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
import com.iam.org.command.NodeChange;
import com.iam.org.command.NodeCommandService;
import com.iam.org.command.NodeCommandService.Workspace;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

import static com.iam.org.command.NodeChange.invalid;

@RestController
@ConditionalOnBean(NodeWriteController.Access.class)
@RequestMapping(value = "/api/v2/tenants/{tenant_id}/nodes", produces = MediaType.APPLICATION_JSON_VALUE,
        consumes = MediaType.APPLICATION_JSON_VALUE)
public class NodeWriteController {
    private static final Logger LOG = LoggerFactory.getLogger(NodeWriteController.class);

    // 真实工作区和结构保护机制贯通前不提供实现。必须验证工作区 Cookie、Origin 和 CSRF。
    @FunctionalInterface
    public interface Access {
        Workspace authenticate(HttpServletRequest request, String contextVersion, String csrf);
    }

    private final Access access;
    private final NodeCommandService commands;
    private final CommandAudit audit;
    private final ContentNegotiationManager negotiation;

    public NodeWriteController(Access access, NodeCommandService commands, CommandAudit audit,
                               ContentNegotiationManager negotiation) {
        this.access = access;
        this.commands = commands;
        this.audit = audit;
        this.negotiation = negotiation;
    }

    @PostMapping
    public ResponseEntity<?> create(@PathVariable("tenant_id") String tenant, HttpServletRequest request) {
        return write(tenant, null, request);
    }

    @PatchMapping("/{node_id}")
    public ResponseEntity<?> edit(@PathVariable("tenant_id") String tenant, @PathVariable("node_id") String node,
                                  HttpServletRequest request) {
        return write(tenant, node, request);
    }

    private ResponseEntity<?> write(String tenant, String node, HttpServletRequest http) {
        UUID requestId = GlobalExceptionHandler.requestId(http);
        boolean create = node == null;
        Actor actor = new Actor(null, null, InternalJson.parseId(tenant));
        UUID target = InternalJson.parseId(node);
        UUID key = null;
        String action = create ? "org.create" : "org.edit";
        try {
            String version = header(http, "X-Context-Version", true);
            String csrf = header(http, "X-CSRF-Token", true);
            if (!version.matches("[1-9][0-9]{0,18}") || csrf.length() > 512) throw invalid();
            Workspace workspace = access.authenticate(http, version, csrf);
            actor = workspace.actor();
            if (!NodeChange.id(tenant).equals(actor.tenantId())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
            if (!version.equals(workspace.contextVersion())) {
                throw new CommandConflict(CommandConflict.Code.ROLE_CONTEXT_CHANGED);
            }
            if (!http.getParameterMap().isEmpty() || !InternalJson.supportsUtf8(MediaType.parseMediaType(http.getContentType()))
                    || !create && target == null) throw invalid();
            if (negotiation.resolveMediaTypes(new ServletWebRequest(http)).stream().noneMatch(type ->
                    type.isCompatibleWith(MediaType.APPLICATION_JSON) && type.getQualityValue() > 0
                            && InternalJson.supportsUtf8(type))) throw invalid();

            if (create) key = NodeChange.id(header(http, "Idempotency-Key", true));
            Long expected = create ? null : revision(header(http, "X-Expected-Revision", true));
            Long policy = revision(header(http, "X-Policy-Revision", false));
            NodeChange change = NodeChange.parse(http.getInputStream(), create);
            action = change.action();
            var request = new Request(requestId, actor, action, target, key);
            var result = commands.write(workspace, request, change, expected, policy);
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).cacheControl(CacheControl.noStore())
                    .header("X-Policy-Revision", Long.toString(result.policyRevision())).body(result.receipt());
        } catch (BusinessException | CommandConflict rejected) {
            String code = rejected instanceof BusinessException failure ? failure.code().name()
                    : ((CommandConflict) rejected).code().name();
            failure(http, new Request(requestId, actor, action, target, key), code);
            if (rejected instanceof BusinessException failure) throw failure;
            return error(requestId, 409, code, "请求冲突，请核对当前状态");
        } catch (IOException | org.springframework.web.HttpMediaTypeNotAcceptableException malformed) {
            failure(http, new Request(requestId, actor, action, target, key), "INVALID_REQUEST");
            throw invalid();
        } catch (RuntimeException unknown) {
            failure(http, new Request(requestId, actor, action, target, key), "INTERNAL_ERROR");
            LOG.error("{}", CommandFailure.nodeWriteFailed(http));
            return error(requestId, 500, "INTERNAL_ERROR", "操作结果未确认，请先核实状态");
        }
    }

    private void failure(HttpServletRequest http, Request request, String reason) {
        try {
            audit.failure(request, reason);
        } catch (RuntimeException unavailable) {
            LOG.error("{}", CommandFailure.nodeAuditUnavailable(http, request.action(), reason));
        }
    }

    private static ResponseEntity<ApiError> error(UUID id, int status, String code, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).cacheControl(CacheControl.noStore())
                .body(new ApiError(code, message, id, null, null));
    }

    private static String header(HttpServletRequest request, String name, boolean required) {
        var values = request.getHeaders(name);
        if (!values.hasMoreElements()) {
            if (required) throw invalid();
            return null;
        }
        String value = values.nextElement();
        if (value.isBlank() || values.hasMoreElements()) throw invalid();
        return value;
    }

    private static Long revision(String raw) {
        if (raw == null) return null;
        if (!raw.matches("[1-9][0-9]{0,15}")) throw invalid();
        long value = Long.parseLong(raw);
        if (value > 9_007_199_254_740_991L) throw invalid();
        return value;
    }
}
