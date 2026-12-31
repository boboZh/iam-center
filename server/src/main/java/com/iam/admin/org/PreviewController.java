package com.iam.admin.org;

import com.iam.common.ApiError;
import com.iam.common.v2.CommandConflict;
import com.iam.org.affiliation.AffiliationService;
import com.iam.org.affiliation.Affiliations;
import com.iam.org.affiliation.MemberDirectory;
import com.iam.org.command.NodeChange;
import com.iam.org.command.NodeCommandService;
import com.iam.org.command.NodeImpact;
import com.iam.org.query.NodeQueryService.Result;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import static com.iam.org.command.NodeChange.invalid;

@RestController
@ConditionalOnBean(MemberAccessController.Access.class)
public class PreviewController {
    private final MemberAccessController.Access access;
    private final AffiliationService affiliations;
    private final NodeCommandService nodes;
    private final ContentNegotiationManager negotiation;

    public PreviewController(MemberAccessController.Access access, AffiliationService affiliations,
                             NodeCommandService nodes, ContentNegotiationManager negotiation) {
        this.access = access;
        this.affiliations = affiliations;
        this.nodes = nodes;
        this.negotiation = negotiation;
    }

    @PostMapping(value = "/api/v2/tenants/{tenant_id}/preview", consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<NodeImpact> preview(@PathVariable("tenant_id") String tenant, HttpServletRequest http,
                                               HttpServletResponse response) {
        var session = MemberAccessController.session(access, http, tenant, true);
        var input = MemberAccessController.body(http, response, negotiation);
        if (input.size() != 3 || !input.path("kind").isTextual() || !input.has("change")) throw invalid();
        var id = NodeChange.id(input.path("id").textValue());
        var change = input.get("change");
        var impact = switch (input.get("kind").textValue()) {
            case "NODE" -> nodeSamples(nodes.preview(session.workspace(), id, NodeChange.edit(change)));
            case "AFFILIATIONS" -> affiliations.preview(session, id, Affiliations.parse(change));
            default -> throw invalid();
        };
        return MemberAccessController.success(new Result<>(impact, impact.policyRevision()));
    }

    // 节点侧按 100 字符截断后，可能只剩不换行空格。保留其已有的数字遮蔽。
    private static NodeImpact nodeSamples(NodeImpact impact) {
        var samples = impact.affectedSamples().stream()
                .map(s -> new NodeImpact.Sample(s.membershipId(), MemberDirectory.displayName(s.displayName()), s.roleIds()))
                .toList();
        return new NodeImpact(impact.policyRevision(), impact.affectedMembers(), impact.affectedStores(),
                impact.requiresRelogin(), samples);
    }

    @ExceptionHandler(CommandConflict.class)
    ResponseEntity<ApiError> conflict(CommandConflict failure, HttpServletRequest request) {
        return MemberAccessController.conflictResponse(failure, request);
    }
}
