package com.iam.audit;

import java.util.UUID;
import java.util.function.Supplier;

import com.iam.common.BusinessException;
import com.iam.common.GlobalExceptionHandler;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Service
public class SecurityAudit {
    private static final Logger log = LoggerFactory.getLogger(SecurityAudit.class);
    private final JdbcTemplate jdbc;
    private final TransactionTemplate independent;

    public SecurityAudit(JdbcTemplate jdbc, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        independent = new TransactionTemplate(manager);
        independent.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** 包围完整业务事务。目标只传内部标识或固定资源名，禁止传请求体、异常消息和响应。 */
    public <T> T execute(UUID actor, UUID tenant, String action, String target, Supplier<T> operation) {
        var request = RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest() : null;
        T value;
        try {
            value = operation.get();
        } catch (RuntimeException failure) {
            String reason = failure instanceof BusinessException rejected ? rejected.code().name() : null;
            try {
                insert(request, actor, tenant, action, target, false, reason);
            } catch (RuntimeException auditFailure) {
                log.error("Security audit unavailable for {}", action);
            }
            throw failure;
        }
        // 业务已提交，审计异常不能诱导重试或造成一次性凭证丢失。
        try {
            insert(request, actor, tenant, action, target, true, null);
        } catch (RuntimeException auditFailure) {
            log.error("Security audit unavailable for {}", action);
        }
        return value;
    }

    public void record(HttpServletRequest request, UUID actor, UUID tenant, String action, String target,
                       boolean success, UUID operation) {
        insert(request, actor, tenant, action, target, success, operation == null ? null : "operation_id=" + operation);
    }

    private void insert(HttpServletRequest request, UUID actor, UUID tenant, String action, String target,
                        boolean success, String summary) {
        UUID requestId = request == null ? UUID.randomUUID() : GlobalExceptionHandler.requestId(request);
        String ip = request == null ? null : request.getRemoteAddr();
        String device = deviceInfo(request == null ? null : request.getHeader("User-Agent"));
        independent.executeWithoutResult(status -> jdbc.update("""
                INSERT INTO iam_audit_log(request_id, actor_id, tenant_id, action, target, result, ip, device_info, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?::inet, ?, ?)
                """, requestId.toString(), actor, tenant, action, target, success ? "SUCCESS" : "FAILURE",
                ip, device, summary));
    }

    // 只记录固定设备类别，避免写入原始请求头中的标识符或凭证。
    private static String deviceInfo(String agent) {
        if (agent == null || agent.isBlank()) {
            return "UNKNOWN";
        }
        if (agent.contains("Android") || agent.contains("iPhone") || agent.contains("iPad")) {
            return "MOBILE";
        }
        if (agent.contains("Windows NT") || agent.contains("Macintosh") || agent.contains("X11")) {
            return "DESKTOP";
        }
        return "OTHER";
    }
}
