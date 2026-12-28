package com.iam.identity;

import java.util.Map;
import java.util.function.Supplier;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import static com.iam.identity.WechatHttp.unavailable;

@Component
public final class WechatPhoneVerifyProvider implements PhoneVerifyProvider<WechatPhoneVerifyProvider.PhoneContext> {
    /** 调用方按已复核的小程序注册信息从服务端密钥配置解析，禁止从绑定请求反序列化。 */
    public record MiniApp(String appId, String appSecret) {
        @Override
        public String toString() {
            return "MiniApp[redacted]";
        }
    }

    /** 只在手机号授权码通过本地校验后才取证。 */
    public record PhoneContext(String appId, Supplier<PhoneToken> accessToken) {
        @Override public String toString() { return "PhoneContext[REDACTED]"; }
    }

    /** 拒绝回调只针对本次取得的版本，不能重放一次性手机号授权码。 */
    public record PhoneToken(String value, Runnable onRejected) {
        @Override public String toString() { return "PhoneToken[REDACTED]"; }
    }

    private final RestClient client;

    public WechatPhoneVerifyProvider() {
        this(WechatHttp.client());
    }

    WechatPhoneVerifyProvider(RestClient client) {
        this.client = client;
    }

    @Override
    public Method method() {
        return Method.WECHAT_PHONE_CODE;
    }

    @Override
    public String verify(PhoneContext app, String code) {
        if (code == null || code.isBlank()) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        if (app == null || app.appId() == null || app.appId().isBlank()
                || app.accessToken() == null) {
            throw unavailable();
        }

        PhoneToken token = app.accessToken().get();
        if (token == null || token.value() == null || token.value().isBlank()) throw unavailable();
        JsonNode result = WechatHttp.post(client,
                "https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token={token}",
                Map.of("code", code), token.value());
        int error = WechatHttp.errorCode(result);
        if (error == 40001 || error == 40014 || error == 42001) {
            token.onRejected().run();
            throw unavailable();
        }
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
}
