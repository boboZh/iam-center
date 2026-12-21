package com.iam.common;

import java.util.Optional;

import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;

public final class CredentialProperties {
    private CredentialProperties() {
    }

    // 直接按 Spring 优先级读取，避免解析凭证中的占位符或在解析异常中输出原文。
    public static Optional<String> find(ConfigurableEnvironment environment, String name) {
        for (PropertySource<?> source : environment.getPropertySources()) {
            Object value = source.getProperty(name);
            if (value instanceof String credential) {
                return Optional.of(credential);
            }
            if (value != null) {
                throw new IllegalStateException(name + " 必须是字符串");
            }
        }
        return Optional.empty();
    }

    public static String require(ConfigurableEnvironment environment, String name) {
        return find(environment, name).orElseThrow(() -> new IllegalStateException("缺少引导凭证 " + name));
    }
}
