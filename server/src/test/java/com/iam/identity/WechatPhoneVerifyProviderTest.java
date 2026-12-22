package com.iam.identity;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

class WechatPhoneVerifyProviderTest {
    private static final MiniApp APP = new MiniApp("wx-one", "test-secret");
    private static final String TOKEN_URL = "https://api.weixin.qq.com/cgi-bin/stable_token";
    private static final String PHONE_URL =
            "https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token=test-token";
    private static final String SUCCESS = """
            {"errcode":0,"phone_info":{"countryCode":86,"purePhoneNumber":"138 0013 8000",
              "watermark":{"appid":"wx-one"}}}
            """;

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final PhoneVerifyProvider<MiniApp> provider = new WechatPhoneVerifyProvider(builder.build());

    @AfterEach
    void verifyRequests() {
        server.verify();
    }

    @ParameterizedTest
    @ValueSource(strings = {"86", "\"86\""})
    void returnsOnlyNormalizedWechatNumber(String countryCode) {
        expectPhone(SUCCESS.replace("86", countryCode));
        assertThat(provider.method()).isEqualTo(PhoneVerifyProvider.Method.WECHAT_PHONE_CODE);
        assertThat(provider.verify(APP, "phone-code")).isEqualTo("13800138000");
        assertThat(APP.toString()).doesNotContain("test-secret");
    }

    @Test
    void rejectsBlankCodeBeforeNetworkCall() {
        assertThatThrownBy(() -> provider.verify(APP, " "))
                .isInstanceOf(BusinessException.class).hasMessage("INVALID_REQUEST");
    }

    @Test
    void tokenFailureStopsBeforePhoneExchange() {
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess(
                "{\"errcode\":40013,\"access_token\":\"test-token\"}", MediaType.APPLICATION_JSON));
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"40029", "40163"})
    void rejectsInvalidOrConsumedCode(String error) {
        expectPhone(SUCCESS.replace("\"errcode\":0", "\"errcode\":" + error));
        expectFailure(ErrorCode.INVALID_CREDENTIALS);
    }

    @Test
    void rejectsAnotherMiniApp() {
        expectPhone(SUCCESS.replace("wx-one", "wx-other"));
        expectFailure(ErrorCode.INVALID_CREDENTIALS);
    }

    @Test
    void neverMatchesForeignNumberByLocalDigits() {
        expectPhone(SUCCESS.replace("86", "1"));
        expectFailure(ErrorCode.ACCESS_DENIED);
    }

    @Test
    void rejectsInvalidNumber() {
        expectPhone(SUCCESS.replace("138 0013 8000", "123"));
        expectFailure(ErrorCode.INVALID_REQUEST);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "invalid-json", "{\"errcode\":-1}"})
    void failsClosedOnBadResponse(String response) {
        expectPhone(response);
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    @Test
    void rejectsMalformedTokenContentTypeBeforePhoneExchange() {
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess()
                .header("Content-Type", "invalid").body("{\"access_token\":\"test-token\"}"));
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    @Test
    void rejectsMalformedPhoneContentTypeEvenWithValidBody() {
        expectToken();
        server.expect(requestTo(PHONE_URL)).andRespond(withSuccess()
                .header("Content-Type", "invalid").body(SUCCESS));
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    @Test
    void transportFailureDoesNotExposeTokenOrResponse() {
        expectToken();
        server.expect(requestTo(PHONE_URL)).andRespond(withServerError().body("test-secret"));
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    private void expectFailure(ErrorCode error) {
        assertThatThrownBy(() -> provider.verify(APP, "phone-code"))
                .isInstanceOf(BusinessException.class).hasMessage(error.name()).hasNoCause();
    }

    private void expectToken() {
        server.expect(requestTo(TOKEN_URL)).andExpect(method(HttpMethod.POST))
                .andExpect(content().json("""
                        {"grant_type":"client_credential","appid":"wx-one","secret":"test-secret","force_refresh":false}
                        """, org.springframework.test.json.JsonCompareMode.STRICT))
                .andRespond(withSuccess("{\"access_token\":\"test-token\"}", MediaType.APPLICATION_JSON));
    }

    private void expectPhone(String response) {
        expectToken();
        server.expect(requestTo(PHONE_URL)).andExpect(method(HttpMethod.POST))
                .andExpect(content().json("{\"code\":\"phone-code\"}", org.springframework.test.json.JsonCompareMode.STRICT))
                .andRespond(withSuccess(response, MediaType.TEXT_PLAIN));
    }
}
