package com.iam.identity;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import static com.iam.identity.WechatHttp.unavailable;

@Component
public final class WechatStableTokenClient {
    private static final String URL = "https://api.weixin.qq.com/cgi-bin/stable_token";
    public enum Usage { PHONE, BACKGROUND }

    private final RestClient phone;
    private final RestClient background;
    private final Clock clock;

    @Autowired
    public WechatStableTokenClient(WechatTokenSettings settings, Clock clock) {
        this.phone = WechatHttp.client(settings.connectTimeout(), settings.phoneTimeout());
        this.background = WechatHttp.client(settings.connectTimeout(), settings.backgroundTimeout());
        this.clock = clock;
    }

    WechatStableTokenClient(RestClient client, Clock clock) {
        this.phone = client;
        this.background = client;
        this.clock = clock;
    }

    public record Token(String value, Instant expiresAt) {
        public long remainingSeconds(Clock clock) {
            long seconds = Duration.between(clock.instant(), expiresAt).toSeconds();
            if (seconds < 1) throw unavailable();
            return seconds;
        }

        @Override public String toString() { return "Token[REDACTED]"; }
    }

    public Token fetch(MiniApp app, Usage usage) {
        RestClient client = usage == Usage.PHONE ? phone : background;
        // 按请求开始时间保守计算截止，不能把网络耗时加到微信返回的寿命上。
        Instant start = clock.instant();
        var result = WechatHttp.post(client, URL, Map.of("grant_type", "client_credential",
                "appid", app.appId(), "secret", app.appSecret(), "force_refresh", false));
        String value = result.path("access_token").textValue();
        var lifetime = result.path("expires_in");
        if ((result.has("errcode") && WechatHttp.errorCode(result) != 0) || value == null || value.isBlank()
                || !lifetime.isIntegralNumber() || !lifetime.canConvertToInt() || lifetime.intValue() <= 0) {
            throw unavailable();
        }
        var token = new Token(value, start.plusSeconds(lifetime.intValue()));
        token.remainingSeconds(clock);
        return token;
    }
}
