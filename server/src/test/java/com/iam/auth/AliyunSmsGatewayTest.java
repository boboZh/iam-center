package com.iam.auth;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.aliyun.dysmsapi20170525.Client;
import com.aliyun.teaopenapi.models.Config;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AliyunSmsGatewayTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withBean(Clock.class, Clock::systemUTC)
            .withUserConfiguration(SmsProperties.class, MockSmsGateway.class, AliyunSmsConfiguration.class)
            .withPropertyValues("IAM_SMS_ALIYUN_ENABLED=true", "IAM_SMS_ALIYUN_ENDPOINT=dysmsapi.aliyuncs.com",
                    "IAM_SMS_ALIYUN_ACCESS_KEY_ID=example", "IAM_SMS_ALIYUN_ACCESS_KEY_SECRET=example",
                    "IAM_SMS_ALIYUN_SIGN_NAME=测试签名", "IAM_SMS_ALIYUN_TEMPLATE_CODE=SMS_123");

    @ParameterizedTest
    @ValueSource(strings = {"local", "test", "prod"})
    void completeConfigurationUsesOnlyRealChannel(String profiles) {
        runner.withPropertyValues("spring.profiles.active=" + profiles, "iam.sms.mock=true").run(context -> {
            assertThat(context.getBeanProvider(SmsGateway.class).getIfAvailable()).isInstanceOf(AliyunSmsGateway.class);
            assertThat(context).doesNotHaveBean(MockSmsGateway.class);
            assertThat(context.getBean(Client.class)).isInstanceOf(AliyunSmsClient.class);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"dev", "local,dev"})
    void developmentNeverSendsEvenWhenRealSettingsArePresent(String profiles) {
        runner.withPropertyValues("spring.profiles.active=" + profiles).run(context ->
                assertThat(context).hasSingleBean(MockSmsGateway.class).doesNotHaveBean(Client.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {"IAM_SMS_ALIYUN_ENABLED=false", "IAM_SMS_ALIYUN_SIGN_NAME=",
            "IAM_SMS_ALIYUN_ACCESS_KEY_ID=", "IAM_SMS_ALIYUN_ACCESS_KEY_SECRET=",
            "IAM_SMS_ALIYUN_TEMPLATE_CODE=invalid", "IAM_SMS_ALIYUN_ENDPOINT=dysmsapi.aliyuncs.com.example",
            "spring.profiles.active=dev,test", "spring.profiles.active=prod,dev", "spring.profiles.active=test,production"})
    void missingOrAmbiguousSettingsNeverFallBackToMock(String override) {
        runner.withPropertyValues(override).run(context ->
                assertThat(context).doesNotHaveBean(SmsGateway.class).doesNotHaveBean(Client.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {"local", "test"})
    void incompleteRealConfigurationDoesNotEnableMock(String profile) {
        runner.withPropertyValues("spring.profiles.active=" + profile, "IAM_SMS_ALIYUN_SIGN_NAME=")
                .run(context -> assertThat(context).doesNotHaveBean(SmsGateway.class).doesNotHaveBean(Client.class));
    }

    @Test
    void disabledTestEnvironmentHasNoGateway() {
        runner.withPropertyValues("spring.profiles.active=test", "IAM_SMS_ALIYUN_ENABLED=false")
                .run(context -> assertThat(context).doesNotHaveBean(SmsGateway.class).doesNotHaveBean(Client.class));
    }

    @Test
    void realSdkSignsSingleNumberPreservesZeroesAndDoesNotRetryTimeout() throws Exception {
        var calls = new AtomicInteger();
        var query = new AtomicReference<String>();
        var signed = new AtomicReference<Boolean>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                int attempt = calls.incrementAndGet();
                query.set(URLDecoder.decode(exchange.getRequestURI().getRawQuery(), StandardCharsets.UTF_8));
                var headers = exchange.getRequestHeaders();
                signed.set("SendSms".equals(headers.getFirst("x-acs-action"))
                        && "2017-05-25".equals(headers.getFirst("x-acs-version"))
                        && headers.getFirst("Authorization").startsWith("ACS3-HMAC-SHA256 "));
                if (attempt > 1) {
                    try {
                        Thread.sleep(700);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                    return;
                }
                var body = "{\"Code\":\"OK\",\"BizId\":\"test\"}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        server.start();
        int port = server.getAddress().getPort();
        try {
            // 只有此处的测试客户端可连接本地 HTTP，生产配置限制为官方 HTTPS 域名。
            var client = new Client(new Config().setProtocol("HTTP")
                    .setEndpoint("127.0.0.1:" + port)
                    .setAccessKeyId("example").setAccessKeySecret("example").setReadTimeout(300));
            var gateway = new AliyunSmsGateway(client, "测试签名", "SMS_123");
            gateway.send("13800000000", SmsPurpose.LOGIN, "001234");
            assertThat(signed.get()).isTrue();
            assertThat(query.get()).contains("TemplateParam={\"code\":\"001234\"}", "SignName=测试签名",
                    "TemplateCode=SMS_123", "PhoneNumbers=13800000000");
            assertThatThrownBy(() -> gateway.send("13800000000", SmsPurpose.LOGIN, "001234"))
                    .isInstanceOf(IllegalStateException.class).hasMessage("SMS delivery unavailable").hasNoCause();
            assertThat(calls.get()).isEqualTo(2);
        } finally {
            server.stop(0);
            try (var probe = new ServerSocket()) {
                probe.setReuseAddress(true);
                probe.bind(new InetSocketAddress("127.0.0.1", port));
            }
        }
    }
}
