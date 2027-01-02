package com.iam.audit.v2;

import java.util.UUID;

import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
public class CommandAudit {
    public record Actor(UUID accountId, UUID membershipId, UUID tenantId) {}
    public record Request(UUID requestId, Actor actor, String action, UUID target, UUID key) {}

    private final JdbcTemplate jdbc;

    public CommandAudit(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // 成功审计与对象同事务提交。调用方只提供白名单摘要，不接收原始请求体、异常或请求头。
    @Transactional(propagation = Propagation.MANDATORY)
    public void success(Request request, UUID resource, Long previous, long revision,
                        ObjectNode before, ObjectNode after, ObjectNode affected) {
        insert(request, resource, previous, revision, before, after, affected, null);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void failure(Request request, String reason) {
        insert(request, request.target(), null, null, null, null, null, reason);
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void failure(Request request, String reason, UUID product) {
        if (product == null && ("grant.update".equals(request.action()) || "grant.revoke".equals(request.action()))) {
            product = jdbc.queryForList("SELECT product_id FROM iam_member_grant WHERE tenant_id=? AND id=?",
                    UUID.class, request.actor().tenantId(), request.target()).stream().findFirst().orElse(null);
        }
        ObjectNode affected = product == null ? null
                : com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode().put("product_id", product.toString());
        insert(request, request.target(), null, null, null, null, affected, reason);
    }

    private void insert(Request request, UUID resource, Long previous, Long revision, ObjectNode before,
                        ObjectNode after, ObjectNode affected, String reason) {
        Actor actor = request.actor();
        jdbc.update("""
                INSERT INTO iam_audit_log(request_id, actor_id, membership_id, tenant_id, product_id, action,
                    target, result, summary, before_version, after_version, before_state, after_state, affected_summary)
                VALUES (?, ?, ?, ?, coalesce(?::uuid,'00000000-0000-0000-0000-000000000001'), ?, ?, ?, ?, ?, ?,
                    ?::jsonb, ?::jsonb, jsonb_strip_nulls(jsonb_build_object('request_key', ?::uuid)) || coalesce(?::jsonb,'{}'))
                """, request.requestId().toString(), actor.accountId(), actor.membershipId(), actor.tenantId(),
                affected == null ? null : affected.path("product_id").textValue(),
                request.action(), resource == null ? (request.action().startsWith("role.") ? "roles" : "nodes") : resource.toString(),
                reason == null ? "SUCCESS" : "FAILURE", reason, previous, revision,
                before == null ? null : before.toString(), after == null ? null : after.toString(),
                request.key(), affected == null ? null : affected.toString());
    }
}
