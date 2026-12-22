package com.iam.identity;

/** 由服务端选择策略并提供可信上下文。核验成功才返回与账号查询一致的标准化手机号。 */
public interface PhoneVerifyProvider<C> {
    enum Method {
        WECHAT_PHONE_CODE,
        SMS_CODE
    }

    Method method();

    String verify(C context, String code);
}
