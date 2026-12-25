package com.iam.auth;

/** 正常返回表示网关已接受发送。短信正文、凭证和网关异常均不得记录。 */
interface SmsGateway {
    void send(String phone, SmsPurpose purpose, String code);
}
