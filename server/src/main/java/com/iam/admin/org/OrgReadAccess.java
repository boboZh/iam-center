package com.iam.admin.org;

import java.util.UUID;

import com.iam.org.query.NodeQueryService.Scope;
import jakarta.servlet.http.HttpServletRequest;

/**
 * 工作区接入点。实现须校验工作区会话、同源及 POST 的 CSRF，在当前事务中复核 org.read
 * 并从服务端读取当前身份、上下文和授权根。接通前应用不提供实现，禁止用请求参数构造范围。
 */
@FunctionalInterface
public interface OrgReadAccess {
    Scope requireRead(HttpServletRequest request, UUID tenantId, String contextVersion, String csrfToken);
}
