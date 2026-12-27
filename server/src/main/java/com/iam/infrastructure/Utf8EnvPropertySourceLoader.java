package com.iam.infrastructure;

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Properties;

import org.springframework.boot.env.PropertySourceLoader;
import org.springframework.core.env.PropertiesPropertySource;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.Resource;

/** 仅用于 .env[.iamenv]，避免 Spring Boot 的 .properties 加载器按 ISO-8859-1 解码中文。 */
public final class Utf8EnvPropertySourceLoader implements PropertySourceLoader {
    @Override
    public String[] getFileExtensions() {
        return new String[] {"iamenv"};
    }

    @Override
    public List<PropertySource<?>> load(String name, Resource resource) throws IOException {
        var properties = new Properties();
        try (var reader = new InputStreamReader(resource.getInputStream(), StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        return List.of(new PropertiesPropertySource(name, properties));
    }
}
