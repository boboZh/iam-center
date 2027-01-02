package com.iam.org.impact;

import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.audit.v2.CommandAudit;
import com.iam.audit.v2.CommandAudit.Request;
import com.iam.token.AuthorizationChanges.Target;

/** 和变更同事务写入实际改权目标。预览的样本上限不适用于审计。 */
public final class ImpactAudit {
    private static final int AUDIT_TARGET_BATCH = 200;

    private ImpactAudit() {}

    public static void success(CommandAudit audit, Request request, UUID resource, Long previous, long revision,
                               ObjectNode before, ObjectNode after, ObjectNode summary, List<Target> targets) {
        summary.put("affected_domains", targets.size()).put("requires_relogin", !targets.isEmpty());
        int offset = addTargets(summary, targets, 0);
        audit.success(request, resource, previous, revision, before, after, summary);
        if (offset == targets.size()) return;

        // 主记录只写一次。按同一请求和偏移量续写剩余授权，避免截断或生成超大 JSON。
        var detail = new Request(request.requestId(), request.actor(), request.action() + ".targets",
                resource, request.key());
        while (offset < targets.size()) {
            var page = JsonNodeFactory.instance.objectNode();
            if (summary.has("product_id")) page.set("product_id", summary.get("product_id"));
            offset = addTargets(page, targets, offset);
            audit.success(detail, resource, null, revision, null, null, page);
        }
    }

    private static int addTargets(ObjectNode summary, List<Target> targets, int offset) {
        var entries = summary.put("target_offset", offset).putArray("affected_targets");
        int end = Math.min(offset + AUDIT_TARGET_BATCH, targets.size());
        for (Target target : targets.subList(offset, end)) {
            entries.addObject().put("membership_id", target.member().toString())
                    .put("product_id", target.product().toString());
        }
        return end;
    }
}
