package com.iam.token;

import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
final class AuthStateController {
    // 仅限制请求字段，保留合法 JSON 空白，也不影响回源结果的解析。
    private static final JsonFactory REQUEST_JSON = JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxNestingDepth(1).maxNameLength("membershipId".length()).maxStringLength(36).build())
            .build();
    private static final ObjectReader RESPONSE_JSON = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .build().readerFor(JsonNode.class);
    private final AuthStateLookup lookup;
    private final ContentNegotiationManager negotiation;

    AuthStateController(AuthStateLookup lookup, ContentNegotiationManager negotiation) {
        this.lookup = lookup;
        this.negotiation = negotiation;
    }

    @ModelAttribute
    void prepareJson(ServletWebRequest request, HttpServletResponse response) throws HttpMediaTypeNotAcceptableException {
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        InternalJson.prepareResponse(negotiation, request, response);
    }

    @PostMapping(value = AuthStateLookup.PATH, consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    JsonNode read(@AuthenticationPrincipal String product, @RequestHeader(HttpHeaders.CONTENT_TYPE) MediaType type,
                  InputStream body, HttpServletRequest request) throws IOException {
        var context = parseContext(body, type);
        request.setAttribute(AuthStateLookup.PATH, context.tenant());
        if (!context.product().equals(product)) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        var response = JsonNodeFactory.instance.objectNode();
        for (var entry : lookup.read(context).entrySet()) {
            response.set(entry.getKey(), RESPONSE_JSON.readTree(entry.getValue()));
        }
        return response;
    }

    // 延续 @RequestBody 的缺失正文错误码，不把仅含空白或 BOM 的正文视为缺失。
    private static PushbackInputStream requiredBody(InputStream body) throws IOException {
        var stream = new PushbackInputStream(body);
        int first = stream.read();
        if (first == -1) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        stream.unread(first);
        return stream;
    }

    private static AuthStateLookup.Context parseContext(InputStream body, MediaType type) {
        try (var stream = requiredBody(body);
             var input = REQUEST_JSON.createParser(InternalJson.utf8Body(stream))) {
            if (!InternalJson.supportsUtf8(type) || input.nextToken() != JsonToken.START_OBJECT) {
                throw malformed();
            }
            UUID account = null;
            UUID tenant = null;
            UUID membership = null;
            UUID sid = null;
            String code = null;
            while (input.nextToken() != JsonToken.END_OBJECT) {
                if (input.currentToken() != JsonToken.FIELD_NAME || input.nextToken() != JsonToken.VALUE_STRING) {
                    throw malformed();
                }
                switch (input.currentName()) {
                    case "accountId" -> account = id(input.getText());
                    case "tenantId" -> tenant = id(input.getText());
                    case "membershipId" -> membership = id(input.getText());
                    case "sid" -> sid = id(input.getText());
                    case "productCode" -> {
                        code = input.getText();
                        if (!code.matches("[A-Z][A-Z0-9_]{0,31}") || code.equals("IAM_ADMIN")) {
                            throw malformed();
                        }
                    }
                    default -> throw malformed();
                }
            }
            if (account == null || tenant == null || membership == null || sid == null || code == null || input.nextToken() != null) {
                throw malformed();
            }
            return new AuthStateLookup.Context(account, tenant, membership, code, sid);
        } catch (IOException invalid) {
            throw malformed();
        }
    }

    private static UUID id(String raw) {
        if (raw.length() != 36) {
            throw malformed();
        }
        try {
            UUID id = UUID.fromString(raw);
            if (id.toString().equals(raw)) {
                return id;
            }
        } catch (IllegalArgumentException invalid) {
            throw malformed();
        }
        throw malformed();
    }

    private static BusinessException malformed() {
        return new BusinessException(ErrorCode.INVALID_AUTH_STATE_REQUEST);
    }
}
