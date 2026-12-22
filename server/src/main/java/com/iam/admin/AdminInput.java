package com.iam.admin;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;

@JsonDeserialize(using = AdminInput.Reader.class)
record AdminInput(JsonNode body) {
    // 只在管理写入入口启用严格读取。构建树后就无法区分被覆盖的同名字段。
    static final class Reader extends JsonDeserializer<AdminInput> {
        private static final ObjectReader DOCUMENT = JsonMapper.builder()
                .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                        DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                .build().readerFor(JsonNode.class);

        @Override
        public AdminInput deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            return new AdminInput(DOCUMENT.readValue(parser));
        }
    }

    @Override
    public String toString() {
        return "AdminInput[redacted]";
    }

    static void fields(JsonNode body, String... allowed) {
        if (!body.isObject() || body.isEmpty()) {
            throw invalid();
        }
        Set<String> names = Set.of(allowed);
        body.fieldNames().forEachRemaining(name -> {
            if (!names.contains(name)) {
                throw invalid();
            }
        });
    }

    static String text(JsonNode body, String field) {
        String value = body.path(field).textValue();
        if (value == null || value.isEmpty() || !StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
            throw invalid();
        }
        return value;
    }

    static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_REQUEST);
    }

    static UUID id(String raw) {
        try {
            UUID id = UUID.fromString(raw);
            if (id.toString().equals(raw)) {
                return id;
            }
        } catch (IllegalArgumentException ignored) {
            // 非规范或非法 UUID 均返回同一错误。
        }
        throw invalid();
    }

    static <E extends Enum<E>> E choice(JsonNode body, String name, Class<E> type) {
        try {
            return Enum.valueOf(type, text(body, name));
        } catch (IllegalArgumentException ex) {
            throw invalid();
        }
    }
}
