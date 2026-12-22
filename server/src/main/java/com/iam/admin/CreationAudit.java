package com.iam.admin;

import java.util.UUID;

import com.iam.audit.SecurityAudit;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

final class CreationAudit {
    private static final Logger log = LoggerFactory.getLogger(CreationAudit.class);

    private CreationAudit() {}

    // 仅在业务提交、取得真实资源 ID 后记录成功。创建失败由管理过滤器按路由补记。
    static void record(SecurityAudit audit, HttpServletRequest request, UUID actor, UUID tenant,
                       String action, UUID target) {
        try {
            audit.record(request, actor, tenant, action, target.toString(), true, null);
        } catch (RuntimeException failure) {
            // 与 SecurityAudit.execute 一致，审计异常不能中断已提交的一次性凭证交付。
            log.error("Security audit unavailable for {}", action);
        }
    }
}
