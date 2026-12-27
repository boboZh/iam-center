package com.iam.auth;

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class LocalSmsConfigurationTest {
    @Test
    void localImportPreservesChineseSignature(@TempDir Path directory) throws Exception {
        var local = new YamlPropertySourceLoader().load("local", new ClassPathResource("application-local.yml"));
        String location = (String) local.getFirst().getProperty("spring.config.import");
        Path file = directory.resolve(".env");
        Files.writeString(file, "IAM_SMS_ALIYUN_SIGN_NAME=测试签名\n");
        String testLocation = location.replace("file:../.env", file.toUri().toString());

        new ApplicationContextRunner()
                .withPropertyValues("spring.config.import=" + testLocation)
                .withInitializer(new ConfigDataApplicationContextInitializer())
                .run(context -> assertThat(context.getEnvironment().getProperty("IAM_SMS_ALIYUN_SIGN_NAME"))
                        .isEqualTo("测试签名"));
    }
}
