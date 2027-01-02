package com.iam.admin.org;

import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.v2.CommandAudit;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.v2.CommandConflict;
import com.iam.infrastructure.command.CommandResults.Receipt;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.query.NodeQueryService.StaleCursor;
import com.iam.rbac.management.Changes;
import com.iam.rbac.management.PolicyCommands;
import com.iam.rbac.management.RoleDirectory;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.*;

import static com.iam.admin.org.MemberAccessController.*;
import static com.iam.org.command.NodeChange.id;
import static com.iam.org.command.NodeChange.invalid;

@RestController
@RequestMapping(value = "/api/v2/tenants/{tenant}", produces = MediaType.APPLICATION_JSON_VALUE)
public class RoleController {
    private final Access access;
    private final PolicyCommands commands;
    private final RoleDirectory roles;
    private final ContentNegotiationManager negotiation;
    private final CommandAudit audit;

    public RoleController(Access access, PolicyCommands commands, RoleDirectory roles,
                          ContentNegotiationManager negotiation, CommandAudit audit) {
        this.access = access;
        this.commands = commands;
        this.roles = roles;
        this.negotiation = negotiation;
        this.audit = audit;
    }

    private record Filter(UUID product, int limit, String cursor) {}

    private static Filter filter(HttpServletRequest http) {
        parameters(http, Set.of("limit", "cursor", "product_id"));
        String limit = http.getParameter("limit");
        if (limit != null && !limit.matches("[1-9][0-9]?|100")) throw invalid();
        return new Filter(optionalId(http.getParameter("product_id")), limit == null ? 30 : Integer.parseInt(limit),
                http.getParameter("cursor"));
    }

    @GetMapping("/roles")
    public ResponseEntity<RoleDirectory.Page> list(@PathVariable String tenant, HttpServletRequest http) {
        var f = filter(http);
        return success(roles.list(session(access, http, tenant, false), f.product(), f.limit(), f.cursor()));
    }

    @GetMapping("/roles/{role}")
    public ResponseEntity<RoleDirectory.Detail> read(@PathVariable String tenant, @PathVariable String role,
                                                      HttpServletRequest http) {
        parameters(http, Set.of());
        return success(roles.read(session(access, http, tenant, false), id(role)));
    }

    @GetMapping("/roles/{role}/holders")
    public ResponseEntity<MemberDirectory.Page> holders(@PathVariable String tenant, @PathVariable String role,
                                                         HttpServletRequest http) {
        var f = filter(http);
        return success(roles.holders(session(access, http, tenant, false), id(role), f.product(), f.limit(), f.cursor()));
    }

    @GetMapping("/roles/{role}/delegation")
    public ResponseEntity<Changes.Delegation> delegation(@PathVariable String tenant, @PathVariable String role,
                                                          HttpServletRequest http) {
        parameters(http, Set.of());
        return success(roles.delegation(session(access, http, tenant, false), id(role)));
    }

    @PostMapping(value = "/roles", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> create(@PathVariable String tenant, HttpServletRequest http, HttpServletResponse out) {
        return write(tenant, null, Changes.create(json(http, out)), http);
    }

    @PatchMapping(value = "/roles/{role}", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> edit(@PathVariable String tenant, @PathVariable String role,
                                        HttpServletRequest http, HttpServletResponse out) {
        return write(tenant, id(role), Changes.edit(json(http, out)), http);
    }

    @PutMapping(value = "/roles/{role}/domains/{product}", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> domain(@PathVariable String tenant, @PathVariable String role, @PathVariable String product,
                                          HttpServletRequest http, HttpServletResponse out) {
        var domain = Changes.domain(json(http, out));
        if (!id(product).equals(domain.productId())) throw invalid();
        return write(tenant, id(role), domain, http);
    }

    @PutMapping(value = "/roles/{role}/delegation", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> configure(@PathVariable String tenant, @PathVariable String role,
                                             HttpServletRequest http, HttpServletResponse out) {
        return write(tenant, id(role), Changes.delegation(json(http, out)), http);
    }

    @PostMapping(value = "/members/{member}/grants", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> grant(@PathVariable String tenant, @PathVariable String member,
                                         HttpServletRequest http, HttpServletResponse out) {
        return write(tenant, id(member), Changes.grant(json(http, out)), http);
    }

    @PutMapping(value = "/grants/{grant}", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Receipt> update(@PathVariable String tenant, @PathVariable String grant,
                                          HttpServletRequest http, HttpServletResponse out) {
        return write(tenant, id(grant), Changes.nodes(json(http, out), false), http);
    }

    @PostMapping("/grants/{grant}/revoke")
    public ResponseEntity<Receipt> revoke(@PathVariable String tenant, @PathVariable String grant, HttpServletRequest http) {
        parameters(http, Set.of());
        if (http.getContentLengthLong() > 0 || http.getHeader("Transfer-Encoding") != null) throw invalid();
        return write(tenant, id(grant), new Changes.Revoke(), http);
    }

    private JsonNode json(HttpServletRequest http, HttpServletResponse out) {
        return body(http, out, negotiation);
    }

    private ResponseEntity<Receipt> write(String tenant, UUID target, Changes.Change change, HttpServletRequest http) {
        UUID request = GlobalExceptionHandler.requestId(http);
        UUID tenantId = id(tenant);
        var actor = new CommandAudit.Actor(null, null, tenantId);
        UUID key = null;
        try {
            String version = header(http, "X-Context-Version");
            var session = authenticate(access, http, version, true);
            actor = session.workspace().actor();
            checkWorkspace(session, tenantId, version);
            boolean create = change instanceof Changes.Create || change instanceof Changes.GrantCreate;
            if (create) key = id(header(http, "Idempotency-Key"));
            Long expected = create ? null : revision(http, "X-Expected-Revision");
            return success(commands.write(session, target, change, expected, policy(http), key, request));
        } catch (BusinessException | CommandConflict failure) {
            String reason = failure instanceof BusinessException e ? e.code().name() : ((CommandConflict) failure).code().name();
            UUID product = switch (change) {
                case Changes.GrantCreate grant -> grant.key().productId();
                case Changes.Domain domain -> domain.productId();
                default -> null;
            };
            try {
                audit.failure(new CommandAudit.Request(request, actor, PolicyCommands.action(change), target, key), reason, product);
            } catch (RuntimeException unavailable) {
                org.slf4j.LoggerFactory.getLogger(RoleController.class).error("{}",
                        com.iam.common.LogSanitizer.CommandFailure.policyAuditUnavailable(http, reason));
            }
            throw failure;
        }
    }

    @ExceptionHandler({CommandConflict.class, StaleCursor.class})
    ResponseEntity<ApiError> conflict(RuntimeException failure, HttpServletRequest request) {
        return conflictResponse(failure, request);
    }
}
