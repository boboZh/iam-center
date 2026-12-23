package com.iam.common;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.context.request.ServletWebRequest;

public final class InternalJson {
    private InternalJson() {}

    // 先确认客户端接受 UTF-8，再固定 JSON 类型，避免写出时重新选中其他字符集。
    public static void prepareResponse(ContentNegotiationManager negotiation, ServletWebRequest request,
                                       HttpServletResponse response) throws HttpMediaTypeNotAcceptableException {
        for (MediaType type : negotiation.resolveMediaTypes(request)) {
            if (type.isCompatibleWith(MediaType.APPLICATION_JSON) && type.getQualityValue() > 0 && supportsUtf8(type)) {
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                return;
            }
        }
        throw new HttpMediaTypeNotAcceptableException(List.of(MediaType.APPLICATION_JSON));
    }

    public static boolean supportsUtf8(MediaType type) {
        return type.getCharset() == null || StandardCharsets.UTF_8.equals(type.getCharset());
    }

    // 固定严格 UTF-8 解码，保留原先对 UTF-8 BOM 的兼容，不让 Jackson 自动切换到 UTF-16/32。
    public static BufferedReader utf8Body(InputStream body) throws IOException {
        var reader = new BufferedReader(new InputStreamReader(body, StandardCharsets.UTF_8.newDecoder()));
        reader.mark(1);
        if (reader.read() != '\uFEFF') {
            reader.reset();
        }
        return reader;
    }
}
