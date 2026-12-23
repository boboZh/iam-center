package com.iam.auth;

import java.util.Set;
import java.util.function.Function;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import com.iam.token.RefreshTokenStore;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.transaction.TransactionException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.accept.ContentNegotiationManager;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.ServletWebRequest;

@RestController
final class WechatController {
    private final AuthJson json;
    private final ContentNegotiationManager negotiation;
    private final WechatLoginService login;
    private final LoginSourceIp source;
    private final WechatBindingService binding;
    private final WechatRegistrations registrations;
    private final RefreshTokenStore sessions;

    WechatController(AuthJson json, ContentNegotiationManager negotiation, WechatLoginService login,
                     LoginSourceIp source, WechatBindingService binding, WechatRegistrations registrations,
                     RefreshTokenStore sessions) {
        this.json = json;
        this.negotiation = negotiation;
        this.login = login;
        this.source = source;
        this.binding = binding;
        this.registrations = registrations;
        this.sessions = sessions;
    }

    @PostMapping(path = "/api/auth/wechat/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<BusinessTokens> login(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        var request = web.getRequest();
        return execute(web, Set.of("client_id", "code"), body -> {
            var issued = login.login(body.get("client_id").textValue(), body.get("code").textValue(),
                    source.resolve(request), request.getHeader("User-Agent"));
            return BusinessTokens.response(issued.tokens(), issued.fallback());
        });
    }

    @PostMapping(path = "/api/auth/wechat/bind", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<BusinessTokens> bind(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        return execute(web, Set.of("binding_ticket", "phone_code"), body -> {
            var issued = binding.bind(body.get("binding_ticket").textValue(), body.get("phone_code").textValue(),
                    web.getRequest().getHeader("User-Agent"));
            return BusinessTokens.response(issued.tokens(), issued.fallback());
        });
    }

    @PostMapping(path = "/api/auth/refresh", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<BusinessTokens> refresh(ServletWebRequest web) throws HttpMediaTypeNotAcceptableException {
        return execute(web, Set.of("client_id", "refresh_token"), body -> {
            var client = registrations.registered(body.get("client_id").textValue());
            var issued = sessions.refreshMini(body.get("refresh_token").textValue(),
                    client.registration(), client.productActive());
            return BusinessTokens.response(issued, false);
        });
    }

    private ResponseEntity<BusinessTokens> execute(ServletWebRequest web, Set<String> fields,
            Function<JsonNode, ResponseEntity<BusinessTokens>> operation) throws HttpMediaTypeNotAcceptableException {
        var body = json.read(web.getRequest());
        AuthJson.fields(body, fields);
        // 在消费一次性代码、绑定凭证或 RT 之前确认客户端接受 JSON 响应。
        InternalJson.prepareResponse(negotiation, web, web.getResponse());
        try {
            return operation.apply(body);
        } catch (DataAccessException | TransactionException | JwtEncodingException unavailable) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
