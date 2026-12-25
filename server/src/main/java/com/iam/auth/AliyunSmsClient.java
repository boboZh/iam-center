package com.iam.auth;

import java.util.Map;
import java.util.concurrent.TimeUnit;

import com.aliyun.dysmsapi20170525.Client;
import com.aliyun.tea.TeaRequest;
import com.aliyun.teaopenapi.models.Config;
import com.aliyun.teaopenapi.models.OpenApiRequest;
import com.aliyun.teaopenapi.models.Params;
import com.aliyun.teautil.Common;
import com.aliyun.teautil.models.RuntimeOptions;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okio.BufferedSink;

import static com.aliyun.openapiutil.Client.getAuthorization;
import static com.aliyun.openapiutil.Client.getTimestamp;
import static com.aliyun.openapiutil.Client.hash;
import static com.aliyun.openapiutil.Client.hexEncode;

/**
 * 保留 SDK 的 SendSms 参数映射、ACS3 签名工具与响应模型。
 * Tea 1.4.1 未下传调用总超时，且关闭 SDK 重试仍可能触发 HTTP 503 重发，
 * 因此仅为 SendSms 使用独立的传输配置，不修改 SDK 全局连接池。
 */
final class AliyunSmsClient extends Client {
    private static final String ALGORITHM = "ACS3-HMAC-SHA256";
    private static final ObjectReader JSON = new ObjectMapper().readerFor(Map.class)
            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final OkHttpClient http;
    private final HttpUrl endpoint;

    AliyunSmsClient(Config config) throws Exception {
        super(config);
        endpoint = HttpUrl.get(config.getProtocol() + "://" + config.getEndpoint() + "/");
        http = new OkHttpClient.Builder()
                .connectTimeout(config.getConnectTimeout(), TimeUnit.MILLISECONDS)
                .readTimeout(config.getReadTimeout(), TimeUnit.MILLISECONDS)
                .callTimeout(config.getCallTimeout(), TimeUnit.MILLISECONDS)
                .retryOnConnectionFailure(false)
                .followRedirects(false)
                .build();
    }

    @Override
    public Map<String, ?> callApi(Params params, OpenApiRequest input, RuntimeOptions options) throws Exception {
        if (!"SendSms".equals(params.action) || !"POST".equals(params.method) || !"/".equals(params.pathname)
                || input.body != null || input.stream != null) {
            throw new IllegalArgumentException("Expected SendSms query parameters");
        }

        var url = endpoint.newBuilder();
        input.query.forEach(url::addQueryParameter);
        var request = new Request.Builder().url(url.build()).post(new SingleUseBody());
        signedHeaders(params, input.query).forEach(request::header);
        try (var response = http.newCall(request.build()).execute()) {
            if (response.code() != 200) return Map.of("statusCode", response.code());
            Map<?, ?> body = JSON.readValue(response.body().byteStream());
            return Map.of("statusCode", response.code(), "body", body);
        }
    }

    private Map<String, String> signedHeaders(Params params, Map<String, String> query) throws Exception {
        var request = new TeaRequest();
        request.method = params.method;
        request.pathname = params.pathname;
        request.query = query;
        String payloadHash = hexEncode(hash(new byte[0], ALGORITHM));
        request.headers.put("host", endpoint.uri().getRawAuthority());
        request.headers.put("x-acs-action", params.action);
        request.headers.put("x-acs-version", params.version);
        request.headers.put("x-acs-date", getTimestamp());
        request.headers.put("x-acs-signature-nonce", Common.getNonce());
        request.headers.put("x-acs-content-sha256", payloadHash);
        request.headers.put("accept", "application/json");
        request.headers.put("Authorization", getAuthorization(request, ALGORITHM, payloadHash,
                getAccessKeyId(), getAccessKeySecret()));
        return request.headers;
    }

    // SendSms 参数全部在查询串中。即使 POST 正文为空也必须禁止 OkHttp 重放。
    private static final class SingleUseBody extends RequestBody {
        @Override public boolean isOneShot() { return true; }
        @Override public MediaType contentType() { return null; }
        @Override public long contentLength() { return 0; }
        @Override public void writeTo(BufferedSink sink) { }
    }
}
