package com.iam.identity;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Component
public final class WechatCodeExchange {
    private static final String URL = "https://api.weixin.qq.com/sns/jscode2session"
            + "?appid={appid}&secret={secret}&js_code={code}&grant_type=authorization_code";
    private static final ObjectReader JSON = new ObjectMapper().readerFor(JsonNode.class)
            .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY, DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final RestClient client;

    public WechatCodeExchange() {
        this(WechatPhoneVerifyProvider.wechatClient());
    }

    WechatCodeExchange(RestClient client) {
        this.client = client;
    }

    public String openid(MiniApp app, String code) {
        if (code.isBlank() || !StandardCharsets.UTF_8.newEncoder().canEncode(code)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        try {
            var response = client.get().uri(URL, app.appId(), app.appSecret(), code)
                    .retrieve().toEntity(byte[].class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) throw unavailable();
            JsonNode result = JSON.readValue(response.getBody());
            if (result.has("errcode")) {
                var error = result.get("errcode");
                if (!error.isIntegralNumber() || !error.canConvertToInt()) throw unavailable();
                if (error.intValue() == 40029 || error.intValue() == 40163) {
                    throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
                }
                if (error.intValue() != 0) throw unavailable();
            }
            // 不保存 session_key，不读取或关联 unionid。
            String openid = result.path("openid").textValue();
            if (openid == null || openid.isBlank() || openid.indexOf(0) >= 0
                    || !StandardCharsets.UTF_8.newEncoder().canEncode(openid)) throw unavailable();
            return openid;
        } catch (RestClientException | IOException | IllegalArgumentException failure) {
            // 传输异常包含请求 URL 或微信响应，禁止传播。
            throw unavailable();
        }
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
