package com.iam.auth;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.aliyun.teaopenapi.models.Config;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AliyunSmsClientTest {
    private static final byte[] OK = "{\"Code\":\"OK\"}".getBytes(StandardCharsets.UTF_8);
    private final AtomicInteger calls = new AtomicInteger();
    private HttpServer server;
    private AliyunSmsGateway gateway;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var client = new AliyunSmsClient(new Config()
                .setProtocol("HTTP").setEndpoint("127.0.0.1:" + server.getAddress().getPort())
                .setAccessKeyId("example").setAccessKeySecret("example")
                .setConnectTimeout(2000).setReadTimeout(3000).setCallTimeout(5000));
        gateway = new AliyunSmsGateway(client, "测试签名", "SMS_123");
    }

    @AfterEach
    void stop() throws Exception {
        int port = server.getAddress().getPort();
        server.stop(0);
        try (var probe = new ServerSocket()) {
            probe.setReuseAddress(true);
            probe.bind(new InetSocketAddress("127.0.0.1", port));
        }
    }

    @Test
    void signedRequestPreservesTemplateAndLeadingZeroes() {
        var query = new AtomicReference<String>();
        var authorization = new AtomicReference<String>();
        server.createContext("/", exchange -> {
            try (exchange) {
                calls.incrementAndGet();
                query.set(URLDecoder.decode(exchange.getRequestURI().getRawQuery(), StandardCharsets.UTF_8));
                authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
                exchange.sendResponseHeaders(200, OK.length);
                exchange.getResponseBody().write(OK);
            }
        });
        server.start();
        gateway.send("13800000000", SmsPurpose.LOGIN, "001234");
        assertThat(calls.get()).isOne();
        assertThat(query.get()).contains("TemplateParam={\"code\":\"001234\"}", "SignName=测试签名",
                "TemplateCode=SMS_123", "PhoneNumbers=13800000000");
        assertThat(authorization.get()).startsWith("ACS3-HMAC-SHA256 Credential=example,")
                .contains("host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version");
    }

    @Test
    void serviceUnavailableWithImmediateRetryHintIsFinal() {
        server.createContext("/", exchange -> {
            try (exchange) {
                if (calls.incrementAndGet() == 1) {
                    exchange.getResponseHeaders().set("Retry-After", "0");
                    exchange.sendResponseHeaders(503, -1);
                } else {
                    exchange.sendResponseHeaders(200, OK.length);
                    exchange.getResponseBody().write(OK);
                }
            }
        });
        server.start();
        assertThatThrownBy(() -> gateway.send("13800000000", SmsPurpose.LOGIN, "001234"))
                .isInstanceOf(IllegalStateException.class).hasNoCause();
        assertThat(calls.get()).isOne();
    }

    @Test
    void totalTimeoutRejectsLateSuccessEvenWhenEachReadIsTimely() {
        server.createContext("/", exchange -> {
            try (exchange) {
                calls.incrementAndGet();
                exchange.sendResponseHeaders(200, OK.length);
                var out = exchange.getResponseBody();
                // 每次读取间隔小于 3 秒，完整成功响应需要 6 秒。
                for (int i = 0; i < 3; i++) {
                    out.write(OK[i]);
                    out.flush();
                    try {
                        Thread.sleep(2000);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
                out.write(OK, 3, OK.length - 3);
            }
        });
        server.start();
        assertThatThrownBy(() -> gateway.send("13800000000", SmsPurpose.LOGIN, "001234"))
                .isInstanceOf(IllegalStateException.class).hasMessage("SMS delivery unavailable").hasNoCause();
        assertThat(calls.get()).isOne();
    }
}
