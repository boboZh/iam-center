package com.iam.identity;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

@Component
public final class WechatPhoneVerifyProvider implements PhoneVerifyProvider<WechatPhoneVerifyProvider.MiniApp> {
    /** 调用方按已复核的小程序注册信息从服务端密钥配置解析，禁止从绑定请求反序列化。 */
    public record MiniApp(String appId, String appSecret) {
        @Override
        public String toString() {
            return "MiniApp[redacted]";
        }
    }

    private static final ObjectMapper JSON = new ObjectMapper();
    private final RestClient client;

    public WechatPhoneVerifyProvider() {
        this(wechatClient());
    }

    static RestClient wechatClient() {
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
        var factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(Duration.ofSeconds(5));
        return RestClient.builder().requestFactory(factory).build();
    }

    WechatPhoneVerifyProvider(RestClient client) {
        this.client = client;
    }

    @Override
    public Method method() {
        return Method.WECHAT_PHONE_CODE;
    }

    @Override
    public String verify(MiniApp app, String code) {
        if (code == null || code.isBlank()) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        if (app == null || app.appId() == null || app.appId().isBlank()
                || app.appSecret() == null || app.appSecret().isBlank()) {
            throw unavailable();
        }

        String token = accessToken(app);
        JsonNode result = post("https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token={token}",
                Map.of("code", code), token);
        int error = errorCode(result);
        if (error == 40029 || error == 40163) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        if (error != 0) {
            throw unavailable();
        }

        JsonNode phone = result.path("phone_info");
        if (!app.appId().equals(phone.path("watermark").path("appid").textValue())) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        // 微信的 countryCode 可能是字符串或整数，不能丢弃境外区号后匹配国内账号。
        if (!"86".equals(phone.path("countryCode").asText())) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        return InputNormalizer.phone(phone.path("purePhoneNumber").textValue());
    }

    private String accessToken(MiniApp app) {
        JsonNode result = post("https://api.weixin.qq.com/cgi-bin/stable_token", Map.of(
                "grant_type", "client_credential", "appid", app.appId(),
                "secret", app.appSecret(), "force_refresh", false));
        String token = result.path("access_token").textValue();
        if ((result.has("errcode") && errorCode(result) != 0) || token == null || token.isBlank()) {
            throw unavailable();
        }
        return token;
    }

    private static int errorCode(JsonNode result) {
        JsonNode code = result.path("errcode");
        if (!code.isIntegralNumber() || !code.canConvertToInt()) {
            throw unavailable();
        }
        return code.intValue();
    }

    private JsonNode post(String uri, Map<String, ?> body, Object... variables) {
        try {
            var response = client.post().uri(uri, variables).contentType(MediaType.APPLICATION_JSON)
                    .body(body).retrieve().toEntity(byte[].class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) {
                throw unavailable();
            }
            return JSON.readTree(response.getBody());
        } catch (RestClientException | InvalidMediaTypeException | IOException ex) {
            // 传输异常可能包含带令牌的 URL 或响应正文。
            throw unavailable();
        }
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
