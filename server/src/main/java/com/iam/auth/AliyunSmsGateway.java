package com.iam.auth;

import com.aliyun.dysmsapi20170525.Client;
import com.aliyun.dysmsapi20170525.models.SendSmsRequest;
import com.aliyun.dysmsapi20170525.models.SendSmsResponse;
import com.aliyun.teautil.models.RuntimeOptions;

/** 四种用途共用同一验证码模板。用途及流程绑定只在 IAM 内维护。 */
final class AliyunSmsGateway implements SmsGateway {
    private final Client client;
    private final String signName;
    private final String templateCode;

    AliyunSmsGateway(Client client, String signName, String templateCode) {
        this.client = client;
        this.signName = signName;
        this.templateCode = templateCode;
    }

    @Override
    public void send(String phone, SmsPurpose purpose, String code) {
        if (!phone.matches("[0-9]{11}") || !code.matches("[0-9]{6}")) {
            throw new IllegalArgumentException("Invalid SMS input");
        }
        var request = new SendSmsRequest()
                .setPhoneNumbers(phone)
                .setSignName(signName)
                .setTemplateCode(templateCode)
                .setTemplateParam("{\"code\":\"" + code + "\"}");
        // 超时不代表未发送，重试可能重复投递并产生额外费用。
        var options = new RuntimeOptions().setAutoretry(false).setMaxAttempts(1);
        SendSmsResponse response;
        try {
            response = client.sendSmsWithOptions(request, options);
        } catch (Exception failure) {
            if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
            // SDK 异常可能包含请求参数，不保留原文或异常链。
            throw new IllegalStateException("SMS delivery unavailable");
        }
        if (response == null || !Integer.valueOf(200).equals(response.getStatusCode())
                || response.getBody() == null || !"OK".equals(response.getBody().getCode())) {
            throw new IllegalStateException("SMS delivery not acknowledged");
        }
    }
}
