package com.iam.auth;

import java.io.IOException;
import java.io.InputStream;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import com.iam.tenant.WechatRecipients;
import com.iam.tenant.WechatServiceAccess;
import com.iam.tenant.WechatServiceAccess.Operation;
import com.iam.tenant.WechatServiceAccess.Scope;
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
final class InternalWechatController {
    private static final JsonFactory JSON = JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .streamReadConstraints(StreamReadConstraints.builder().maxNameLength(32).maxStringLength(64).build())
            .build();

    private final ContentNegotiationManager negotiation;
    private final WechatServiceAccess access;
    private final WechatRegistrations registrations;
    private final WechatAccessTokens tokens;
    private final WechatRecipients recipients;

    InternalWechatController(ContentNegotiationManager negotiation, WechatServiceAccess access,
                             WechatRegistrations registrations, WechatAccessTokens tokens, WechatRecipients recipients) {
        this.negotiation = negotiation;
        this.access = access;
        this.registrations = registrations;
        this.tokens = tokens;
        this.recipients = recipients;
    }

    @ModelAttribute
    void prepare(ServletWebRequest request, HttpServletResponse response) throws HttpMediaTypeNotAcceptableException {
        InternalJson.prepareResponse(negotiation, request, response);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
    }

    record Credential(String app_id, String access_token, long expires_in, UUID token_version) {
        @Override public String toString() { return "Credential[REDACTED]"; }
    }

    @PostMapping(value = WechatServiceAccess.TOKEN, consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    Credential token(@AuthenticationPrincipal Scope scope, @RequestHeader(HttpHeaders.CONTENT_TYPE) MediaType type,
                     InputStream body) {
        var request = parse(type, body, Operation.WECHAT_TOKEN);
        return access.execute(scope, Operation.WECHAT_TOKEN, request.client(), () -> {
            var mapping = registered(scope, request.client());
            try {
                var token = tokens.forBackground(mapping, request.rejectedVersion());
                return new Credential(token.appId(), token.accessToken(), token.expiresIn(), token.tokenVersion());
            } catch (BusinessException failure) {
                // 取证过程中登记变更不能被误报为服务证书无效。
                if (failure.code() == ErrorCode.INVALID_CREDENTIALS) throw new BusinessException(ErrorCode.ACCESS_DENIED);
                throw failure;
            }
        });
    }

    @PostMapping(value = WechatServiceAccess.RECIPIENT, consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    WechatRecipients.Result resolve(@AuthenticationPrincipal Scope scope,
                                    @RequestHeader(HttpHeaders.CONTENT_TYPE) MediaType type, InputStream body) {
        var request = parse(type, body, Operation.WECHAT_RECIPIENT);
        return access.execute(scope, Operation.WECHAT_RECIPIENT, request.client(), () -> {
            var mapping = registered(scope, request.client());
            return recipients.resolve(scope, request.client(), request.memberships(), request.reference(), () -> {
                // 在订阅及任职的同一快照内复核登记，不在并发替换时切换到另一个 AppID。
                if (!mapping.equals(registered(scope, request.client()))) {
                    throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
                }
                return mapping.appId();
            });
        });
    }

    private WechatRegistrations.Mapping registered(Scope scope, String client) {
        var mapping = registrations.requireActiveProduct(client).mapping();
        if (!scope.product().equals(mapping.productCode())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return mapping;
    }

    private record Request(String client, UUID rejectedVersion, Set<UUID> memberships, String reference) {
        @Override public String toString() { return "Request[REDACTED]"; }
    }

    private Request parse(MediaType type, InputStream body, Operation operation) {
        if (!InternalJson.supportsUtf8(type)) throw invalid();
        try (var input = JSON.createParser(InternalJson.utf8Body(body))) {
            if (input.nextToken() != JsonToken.START_OBJECT) throw invalid();
            String client = null;
            UUID version = null;
            Set<UUID> memberships = null;
            String reference = null;
            while (input.nextToken() == JsonToken.FIELD_NAME) {
                switch (input.currentName()) {
                    case "client_id" -> client = string(input);
                    case "rejected_version" -> {
                        if (operation != Operation.WECHAT_TOKEN) throw invalid();
                        version = InternalJson.parseId(string(input));
                        if (version == null) throw invalid();
                    }
                    case "membership_ids" -> {
                        if (operation != Operation.WECHAT_RECIPIENT) throw invalid();
                        input.nextToken();
                        memberships = InternalJson.readIds(input);
                    }
                    case "consent_session_ref" -> {
                        if (operation != Operation.WECHAT_RECIPIENT) throw invalid();
                        reference = string(input);
                        if (!reference.matches("[0-9a-f]{64}")) throw invalid();
                    }
                    default -> throw invalid();
                }
            }
            if (input.currentToken() != JsonToken.END_OBJECT || input.nextToken() != null
                    || !ClientIds.isBusiness(client)) throw invalid();
            if (operation == Operation.WECHAT_RECIPIENT
                    && (memberships == null || reference != null && memberships.size() != 1)) throw invalid();
            return new Request(client, version, memberships, reference);
        } catch (IOException malformed) {
            throw invalid();
        }
    }

    private static String string(JsonParser input) throws IOException {
        if (input.nextToken() != JsonToken.VALUE_STRING) throw invalid();
        return input.getText();
    }

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_REQUEST);
    }
}
