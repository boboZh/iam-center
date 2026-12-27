package com.iam.auth;

import java.util.Arrays;
import java.util.Set;

import org.springframework.core.env.Environment;

enum SmsGatewayMode {
    MOCK, ALIYUN, DISABLED;

    static SmsGatewayMode select(Environment environment) {
        var profiles = Arrays.asList(environment.getActiveProfiles());
        boolean enabled = "true".equalsIgnoreCase(environment.getProperty("IAM_SMS_ALIYUN_ENABLED"));
        if (profiles.contains("dev")) {
            return Set.of("dev", "local").containsAll(profiles) ? MOCK : DISABLED;
        }
        // 禁止混用部署环境，避免测试或生产环境意外切换到模拟网关。
        if (profiles.size() > 1 && (profiles.contains("local") || profiles.contains("test"))) {
            return DISABLED;
        }
        if (enabled) return ALIYUN;
        return profiles.contains("local") ? MOCK : DISABLED;
    }
}
