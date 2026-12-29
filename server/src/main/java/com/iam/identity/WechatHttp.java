package com.iam.identity;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

final class WechatHttp {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY, DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private WechatHttp() {}

    static RestClient client() {
        return client(Duration.ofSeconds(3), Duration.ofSeconds(5));
    }

    static RestClient client(Duration connect, Duration read) {
        HttpClient http = HttpClient.newBuilder().connectTimeout(connect).build();
        var factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(read);
        return RestClient.builder().requestFactory(factory).build();
    }

    static JsonNode post(RestClient client, String uri, Map<String, ?> body, Object... variables) {
        try {
            // 微信网关可能拒绝长度未知的分块请求（HTTP 412）。按实际发送的 UTF-8 字节数声明长度。
            byte[] payload = JSON.writeValueAsBytes(body);
            var response = client.post().uri(uri, variables).contentType(MediaType.APPLICATION_JSON)
                    .contentLength(payload.length).body(payload).retrieve().toEntity(byte[].class);
            if (!response.getStatusCode().is2xxSuccessful() || response.getBody() == null) throw unavailable();
            JsonNode result = JSON.readValue(response.getBody(), JsonNode.class);
            if (!result.isObject()) throw unavailable();
            return result;
        } catch (RestClientException | IllegalArgumentException | IOException failure) {
            // 传输及解析异常可能包含带令牌的 URL 或响应正文。
            throw unavailable();
        }
    }

    static int errorCode(JsonNode result) {
        JsonNode code = result.path("errcode");
        if (!code.isIntegralNumber() || !code.canConvertToInt()) throw unavailable();
        return code.intValue();
    }

    static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
