package com.iam.identity;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.Assert;

@ConfigurationProperties("iam.wechat.token")
public record WechatTokenSettings(
        @DefaultValue("8") int phoneConcurrency,
        @DefaultValue("2") int backgroundConcurrency,
        @DefaultValue("2") int fallbackPerSecond,
        @DefaultValue("500ms") Duration cacheTimeout,
        @DefaultValue("2s") Duration waitTimeout,
        @DefaultValue("1s") Duration connectTimeout,
        @DefaultValue("5s") Duration phoneTimeout,
        @DefaultValue("2s") Duration backgroundTimeout) {
    public WechatTokenSettings {
        Assert.isTrue(phoneConcurrency > 0 && backgroundConcurrency > 0 && fallbackPerSecond > 0,
                "微信取证并发与降级额度须为正数");
        for (Duration timeout : new Duration[]{cacheTimeout, waitTimeout, connectTimeout, phoneTimeout, backgroundTimeout}) {
            Assert.isTrue(timeout.toMillis() > 0 && timeout.compareTo(Duration.ofMinutes(1)) <= 0,
                    "微信取证超时须在 1ms 至 1min 内");
        }
    }

    public Duration lease() {
        Duration longest = phoneTimeout.compareTo(backgroundTimeout) >= 0 ? phoneTimeout : backgroundTimeout;
        return longest.plus(connectTimeout).plus(cacheTimeout.multipliedBy(2)).plusSeconds(1);
    }
}
