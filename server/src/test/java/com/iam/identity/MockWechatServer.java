package com.iam.identity;

import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

/** 保留真实微信适配器，仅替换出站网络传输。 */
public final class MockWechatServer {
    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    public final WechatCodeExchange exchange = new WechatCodeExchange(builder.build());
    public final WechatPhoneVerifyProvider phones = new WechatPhoneVerifyProvider(builder.build());
    public final WechatStableTokenClient tokens = new WechatStableTokenClient(builder.build(), java.time.Clock.systemUTC());

    public void login(String appId, String code, String openid) {
        server.expect(requestTo("https://api.weixin.qq.com/sns/jscode2session?appid=" + appId
                        + "&secret=mock-secret&js_code=" + code + "&grant_type=authorization_code"))
                .andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"openid\":\"" + openid + "\",\"session_key\":\"ignored-key\"}", MediaType.TEXT_PLAIN));
    }

    public void phone(String appId, String phone) {
        token(appId);
        number(appId, phone, "phone-code");
    }

    public void token(String appId) {
        server.expect(requestTo("https://api.weixin.qq.com/cgi-bin/stable_token"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().json("""
                        {"appid":"%s","secret":"mock-secret","grant_type":"client_credential","force_refresh":false}
                        """.formatted(appId)))
                .andRespond(withSuccess("{\"access_token\":\"mock-token\",\"expires_in\":7200}", MediaType.APPLICATION_JSON));
    }

    public void rejectPhoneToken(int error) {
        server.expect(requestTo("https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token=mock-token"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().json("{\"code\":\"phone-code\"}"))
                .andRespond(withSuccess("{\"errcode\":" + error + "}", MediaType.APPLICATION_JSON));
    }

    public void number(String appId, String phone, String code) {
        server.expect(requestTo("https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token=mock-token"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().json("{\"code\":\"" + code + "\"}"))
                .andRespond(withSuccess("""
                        {"errcode":0,"phone_info":{"purePhoneNumber":"%s","countryCode":"86","watermark":{"appid":"%s"}}}
                        """.formatted(phone, appId), MediaType.APPLICATION_JSON));
    }

    public void verify() {
        server.verify();
    }
}
