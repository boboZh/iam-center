package com.iam.identity;

import java.net.InetSocketAddress;
import java.util.Map;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class WechatHttpTest {
    @Test
    void sendsJsonWithExactByteLengthThroughJdkClient() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/", exchange -> {
                try (exchange) {
                    var headers = exchange.getRequestHeaders();
                    byte[] body = exchange.getRequestBody().readAllBytes();
                    if (headers.containsKey("Transfer-Encoding")
                            || !Integer.toString(body.length).equals(headers.getFirst("Content-Length"))) {
                        exchange.sendResponseHeaders(412, -1);
                        return;
                    }
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
            });
            server.start();
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/";
            var result = WechatHttp.post(WechatHttp.client(), url, Map.of("code", "测试", "force_refresh", false));
            assertThat(result.path("code").textValue()).isEqualTo("测试");
            assertThat(result.path("force_refresh").isBoolean()).isTrue();
            assertThat(result.path("force_refresh").booleanValue()).isFalse();
        } finally {
            server.stop(0);
        }
    }
}
