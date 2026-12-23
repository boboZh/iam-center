package com.iam.identity;

import com.iam.common.BusinessException;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

class WechatCodeExchangeTest {
    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final WechatCodeExchange exchange = new WechatCodeExchange(builder.build());
    private final MiniApp app = new MiniApp("wx-test", "test-secret");

    @ParameterizedTest
    @ValueSource(strings = {"{\"openid\":\"one\"}", "{\"errcode\":0,\"openid\":\"one\",\"unionid\":\"other\",\"session_key\":\"key\"}"})
    void usesOnlyOpenid(String json) {
        server.expect(requestTo("https://api.weixin.qq.com/sns/jscode2session?appid=wx-test&secret=test-secret"
                + "&js_code=a%2Bb%26x%3Dy&grant_type=authorization_code")).andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess(json, MediaType.TEXT_PLAIN));
        assertThat(exchange.openid(app, "a+b&x=y")).isEqualTo("one");
        server.verify();
    }

    @ParameterizedTest
    @ValueSource(ints = {40029, 40163})
    void rejectsBadCode(int error) {
        server.expect(anything()).andRespond(withSuccess("{\"errcode\":" + error + "}", MediaType.APPLICATION_JSON));
        assertThatThrownBy(() -> exchange.openid(app, "code")).isInstanceOf(BusinessException.class)
                .hasMessage("INVALID_CREDENTIALS").hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "invalid", "{\"openid\":1}", "{\"errcode\":-1,\"openid\":\"x\"}",
            "{\"errcode\":\"0\",\"openid\":\"x\"}", "{\"openid\":\"x\",\"openid\":\"y\"}", "{\"unionid\":\"other\"}"})
    void rejectsUntrustedResponse(String body) {
        server.expect(anything()).andRespond(withSuccess(body, MediaType.APPLICATION_JSON));
        assertThatThrownBy(() -> exchange.openid(app, "code")).hasMessage("AUTH_STATE_UNAVAILABLE").hasNoCause();
    }

    @Test
    void hidesTransportDetails() {
        server.expect(anything()).andRespond(withServerError().body("sensitive"));
        assertThatThrownBy(() -> exchange.openid(app, "code")).hasMessage("AUTH_STATE_UNAVAILABLE").hasNoCause();
    }
}
