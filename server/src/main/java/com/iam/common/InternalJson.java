package com.iam.common;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;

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

    public static UUID parseId(String raw) {
        if (raw == null || raw.length() != 36) {
            return null;
        }
        try {
            UUID id = UUID.fromString(raw);
            return id.toString().equals(raw) ? id : null;
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    /** 当前令牌为 START_ARRAY。第 201 个标识到达时停止读取。 */
    public static Set<UUID> readIds(JsonParser input) throws IOException {
        if (input.currentToken() != JsonToken.START_ARRAY) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        Set<UUID> ids = new HashSet<>();
        while (input.nextToken() != JsonToken.END_ARRAY) {
            if (input.currentToken() != JsonToken.VALUE_STRING || ids.size() >= 200) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            UUID id = parseId(input.getText());
            if (id == null || !ids.add(id)) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        if (ids.isEmpty()) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        return ids;
    }
}
