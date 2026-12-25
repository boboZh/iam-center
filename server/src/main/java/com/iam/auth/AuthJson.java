package com.iam.auth;

import java.io.IOException;
import java.util.Set;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

@Component
final class AuthJson {
    private final ObjectReader reader;

    AuthJson(ObjectMapper json) {
        reader = json.readerFor(JsonNode.class).with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY,
                DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    }

    JsonNode read(HttpServletRequest request) {
        // 协商失败时也由全局异常处理器写出固定的 JSON 错误。
        request.setAttribute(ApiError.class.getName(), MediaType.APPLICATION_JSON);
        try {
            if (!InternalJson.supportsUtf8(MediaType.parseMediaType(request.getContentType()))) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            JsonNode body = reader.readValue(InternalJson.utf8Body(request.getInputStream()));
            if (body == null || !body.isObject()) throw new BusinessException(ErrorCode.INVALID_REQUEST);
            return body;
        } catch (IOException | IllegalArgumentException malformed) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }

    static String smsCode(JsonNode body) {
        String code = body.path("code").asText("");
        if (!body.path("code").isTextual() || !code.matches("[0-9]{6}")) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return code;
    }

    static void fields(JsonNode body, Set<String> names) {
        if (body.size() != names.size()
                || names.stream().anyMatch(k -> !body.path(k).isTextual() || body.path(k).textValue().isEmpty())) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
    }
}
