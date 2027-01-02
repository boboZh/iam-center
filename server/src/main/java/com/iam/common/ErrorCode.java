package com.iam.common;

import org.springframework.http.HttpStatus;

/** V1 业务接口错误码。OAuth 协议端点由 SAS 单独处理。 */
public enum ErrorCode {
    INVALID_REQUEST(400, "请求参数不正确"),
    INVALID_REDIRECT_URI(400, "回调地址无效"),
    INVALID_PKCE(400, "PKCE 校验失败"),
    INVALID_AUTH_STATE_REQUEST(400, "授权状态查询参数无效"),

    INVALID_CREDENTIALS(401, "登录凭证无效"),
    INVALID_TOKEN(401, "令牌无效"),
    TOKEN_EXPIRED(401, "令牌已过期"),
    REAUTH_REQUIRED(401, "您的门店或角色权限已变更，请重新登录"),
    SESSION_REVOKED(401, "会话已失效，请重新登录"),
    ACCOUNT_DISABLED(401, "账号已停用"),
    ACCOUNT_VERSION_MISMATCH(401, "账号信息已变更，请重新登录"),
    TENANT_DISABLED(401, "租户已停用"),
    TENANT_VERSION_MISMATCH(401, "租户信息已变更，请重新登录"),
    MEMBERSHIP_REVOKED(401, "成员资格已失效"),
    MEMBERSHIP_VERSION_MISMATCH(401, "成员信息已变更，请重新登录"),
    ENTITLEMENT_VERSION_MISMATCH(401, "订阅信息已变更，请重新登录"),
    REFRESH_REPLAY_DETECTED(401, "刷新凭证已被使用，请重新登录"),

    PRODUCT_NOT_SUBSCRIBED(403, "产品订阅无效，请联系管理员"),
    NO_AVAILABLE_TENANT(403, "没有可用租户，请联系管理员"),
    LOCAL_USER_NOT_AUTHORIZED(403, "业务账号未获授权"),
    FORBIDDEN_ADMIN_SCOPE(403, "超出管理权限范围"),
    ACCESS_DENIED(403, "无权访问，请联系管理员"),

    MEMBERSHIP_NOT_FOUND(404, "未找到有效成员关系"),
    AUTH_CONTEXT_NOT_FOUND(404, "授权上下文不存在"),
    NOT_FOUND(404, "资源不存在"),
    UNBOUND_EXTERNAL_IDENTITY(409, "请先绑定手机号"),
    IDENTITY_CONFLICT(409, "绑定关系冲突，请联系管理员"),
    RESOURCE_CONFLICT(409, "资源状态冲突"),
    RATE_LIMITED(429, "请求过于频繁，请稍后重试"),
    AUTH_STATE_UNAVAILABLE(503, "授权状态暂时不可用");

    private final HttpStatus status;
    private final String message;

    ErrorCode(int status, String message) {
        this.status = HttpStatus.valueOf(status);
        this.message = message;
    }

    public HttpStatus status() {
        return status;
    }

    public String message() {
        return message;
    }
}
