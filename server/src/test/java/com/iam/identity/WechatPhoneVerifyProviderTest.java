package com.iam.identity;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import com.iam.identity.WechatPhoneVerifyProvider.PhoneContext;
import com.iam.identity.WechatPhoneVerifyProvider.PhoneToken;
import com.iam.identity.WechatStableTokenClient.Usage;
import com.iam.support.AdjustableClock;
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
    private final WechatStableTokenClient tokens = new WechatStableTokenClient(builder.build(), java.time.Clock.systemUTC());
    private final AtomicInteger rejections = new AtomicInteger();
    private final PhoneContext context = new PhoneContext(APP.appId(),
            () -> new PhoneToken(tokens.fetch(APP, Usage.PHONE).value(), rejections::incrementAndGet));
    private final PhoneVerifyProvider<PhoneContext> provider = new WechatPhoneVerifyProvider(builder.build());

    @AfterEach
    void verifyRequests() {
        server.verify();
    }

    @ParameterizedTest
    @ValueSource(strings = {"86", "\"86\""})
    void returnsOnlyNormalizedWechatNumber(String countryCode) {
        expectPhone(SUCCESS.replace("86", countryCode));
        assertThat(provider.method()).isEqualTo(PhoneVerifyProvider.Method.WECHAT_PHONE_CODE);
        assertThat(provider.verify(context, "phone-code")).isEqualTo("13800138000");
        assertThat(APP.toString()).doesNotContain("test-secret");
    }

    @Test
    void rejectsBlankCodeBeforeNetworkCall() {
        assertThatThrownBy(() -> provider.verify(context, " "))
                .isInstanceOf(BusinessException.class).hasMessage("INVALID_REQUEST");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "null", "{}", "{\"access_token\":\"x\"}",
            "{\"access_token\":\" \",\"expires_in\":7200}", "{\"access_token\":\"x\",\"expires_in\":0}",
            "{\"access_token\":\"x\",\"expires_in\":-1}", "{\"access_token\":\"x\",\"expires_in\":1.5}",
            "{\"access_token\":\"x\",\"expires_in\":\"7200\"}", "{\"access_token\":\"x\",\"expires_in\":4294967297}",
            "{\"access_token\":\"x\",\"expires_in\":5,\"expires_in\":6}", "{\"access_token\":\"x\",\"expires_in\":6} {}"})
    void invalidLifetimeOrPayloadNeverConsumesPhoneCode(String body) {
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess(body, MediaType.APPLICATION_JSON));
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    @Test
    void countsOnlyWholeSecondsAndDeductsNetworkTime() {
        var clock = new AdjustableClock(Instant.EPOCH);
        var tokens = new WechatStableTokenClient(builder.build(), clock);
        server.expect(requestTo(TOKEN_URL)).andRespond(request -> {
            clock.advance(Duration.ofMillis(1100));
            return withSuccess("{\"access_token\":\"private-value\",\"expires_in\":10}", MediaType.APPLICATION_JSON)
                    .createResponse(request);
        });
        var token = tokens.fetch(APP, Usage.PHONE);
        assertThat(token.remainingSeconds(clock)).isEqualTo(8);
        assertThat(token.toString()).doesNotContain("private-value");
        clock.advance(Duration.ofSeconds(8));
        assertThatThrownBy(() -> token.remainingSeconds(clock)).hasMessage("AUTH_STATE_UNAVAILABLE");
    }

    @Test
    void tokenFailureStopsBeforePhoneExchange() {
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess(
                "{\"errcode\":40013,\"access_token\":\"test-token\",\"expires_in\":7200}", MediaType.APPLICATION_JSON));
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"40029", "40163"})
    void rejectsInvalidOrConsumedCode(String error) {
        expectPhone(SUCCESS.replace("\"errcode\":0", "\"errcode\":" + error));
        expectFailure(ErrorCode.INVALID_CREDENTIALS);
        assertThat(rejections).hasValue(0);
    }

    @ParameterizedTest
    @ValueSource(ints = {40001, 40014, 42001})
    void reportsOnlyExplicitTokenRejectionWithoutReplayingPhoneCode(int error) {
        expectPhone("{\"errcode\":" + error + "}");
        expectFailure(ErrorCode.AUTH_STATE_UNAVAILABLE);
        assertThat(rejections).hasValue(1);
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
        assertThat(rejections).hasValue(0);
    }

    @Test
    void rejectsMalformedTokenContentTypeBeforePhoneExchange() {
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess()
                .header("Content-Type", "invalid").body("{\"access_token\":\"test-token\",\"expires_in\":7200}"));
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
        assertThat(rejections).hasValue(0);
    }

    private void expectFailure(ErrorCode error) {
        assertThatThrownBy(() -> provider.verify(context, "phone-code"))
                .isInstanceOf(BusinessException.class).hasMessage(error.name()).hasNoCause();
    }

    private void expectToken() {
        server.expect(requestTo(TOKEN_URL)).andExpect(method(HttpMethod.POST))
                .andExpect(content().json("""
                        {"grant_type":"client_credential","appid":"wx-one","secret":"test-secret","force_refresh":false}
                        """, org.springframework.test.json.JsonCompareMode.STRICT))
                .andRespond(withSuccess("{\"access_token\":\"test-token\",\"expires_in\":7200}", MediaType.APPLICATION_JSON));
    }

    private void expectPhone(String response) {
        expectToken();
        server.expect(requestTo(PHONE_URL)).andExpect(method(HttpMethod.POST))
                .andExpect(content().json("{\"code\":\"phone-code\"}", org.springframework.test.json.JsonCompareMode.STRICT))
                .andRespond(withSuccess(response, MediaType.TEXT_PLAIN));
    }
}
