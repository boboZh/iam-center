package com.iam.admin.bff;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

@Component
final class BffAuthorized {
    private final BffSessions sessions;
    private final BffTokens tokens;
    private final ObjectMapper json;

    BffAuthorized(BffSessions sessions, BffTokens tokens, ObjectMapper json) {
        this.sessions = sessions;
        this.tokens = tokens;
        this.json = json;
    }

    BffSessions.View view(String cookie, HttpServletResponse response) {
        return execute(cookie, response, sessions::view);
    }

    HttpResponse<byte[]> send(String cookie, HttpServletResponse response,
                              Function<String, HttpResponse<byte[]>> call) {
        return execute(cookie, response, session -> {
            sessions.requireUnexpiredAccess(session);
            var result = call.apply(session.access());
            if (result.statusCode() == 401) {
                if (expired(result.body())) throw new BusinessException(ErrorCode.TOKEN_EXPIRED);
                clear(cookie, response);
            }
            return result;
        });
    }

    private boolean expired(byte[] body) {
        try {
            var error = json.readTree(body);
            return error != null && "TOKEN_EXPIRED".equals(error.path("code").textValue());
        } catch (IOException malformed) {
            return false;
        }
    }

    private <T> T execute(String cookie, HttpServletResponse response, Function<BffSessions.Session, T> call) {
        try {
            var snapshot = sessions.read(cookie);
            BffFailureAudit.authenticated(snapshot.session().claims());
            try {
                return call.apply(snapshot.session());
            } catch (BusinessException denied) {
                // 只有明确的鉴权阶段过期才重发一次。超时、连接错误及其他状态均不重发。
                if (denied.code() != ErrorCode.TOKEN_EXPIRED) throw denied;
                return call.apply(sessions.refresh(cookie, snapshot, tokens));
            }
        } catch (BusinessException failure) {
            if (failure.code().status().value() == 401) clear(cookie, response);
            throw failure;
        } catch (DataAccessException failure) {
            throw BffTransport.unavailable();
        }
    }

    void clear(String cookie, HttpServletResponse response) {
        if (cookie == null) return;
        response.setHeader(HttpHeaders.SET_COOKIE, BffBrowser.setCookie(""));
        try {
            sessions.clear(cookie);
        } catch (DataAccessException failure) {
            throw BffTransport.unavailable();
        }
    }
}
