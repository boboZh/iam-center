package com.iam.admin.bff;

import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.common.BusinessException;
import org.springframework.context.ApplicationContext;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** 对真实 SAS 响应的副本逐项改动，确认管理 BFF 拒绝不符合入口或 grant 的字段。 */
public final class AdminBffResponseChecks {
    @FunctionalInterface
    public interface Rotate {
        ObjectNode request(String refresh) throws Exception;
    }

    public static void verify(ApplicationContext context, String entry, String nonce, ObjectNode code, Rotate rotate)
            throws Exception {
        var tokens = context.getBean(BffTokens.class);
        var original = tokens.validate(code, entry, nonce, null);
        rejectChanges(tokens, entry, nonce, code, null);
        var refresh = rotate.request(original.refresh());
        tokens.validate(refresh, entry, nonce, original);
        tokens.validate(refresh.deepCopy().put("id_token", code.path("id_token").textValue()), entry, nonce, original);
        rejectChanges(tokens, entry, nonce, refresh, original);
    }

    private static void rejectChanges(BffTokens tokens, String entry, String nonce, ObjectNode body, BffSessions.Session previous) {
        for (var key : List.of("access_token", "refresh_token", "expires_in", "token_type", "id_token", "tenant_id")) {
            if (!body.has(key) || previous != null && key.equals("id_token")) continue;
            var missing = body.deepCopy();
            missing.remove(key);
            assertThatThrownBy(() -> tokens.validate(missing, entry, nonce, previous)).as(key).isInstanceOf(BusinessException.class);
        }
        for (var invalid : List.of(body.deepCopy().put("tenant_fallback", false),
                body.deepCopy().put("scope", "openid"), body.deepCopy().put("id_token", body.path("access_token").textValue()),
                body.deepCopy().put("tenant_id", UUID.randomUUID().toString()), body.deepCopy().put("expires_in", 0),
                body.deepCopy().put("refresh_token", UUID.randomUUID().toString()))) {
            assertThatThrownBy(() -> tokens.validate(invalid, entry, nonce, previous)).isInstanceOf(BusinessException.class);
        }
        tokens.validate(body.deepCopy().put("scope", entry + " openid"), entry, nonce, previous);
    }
}
