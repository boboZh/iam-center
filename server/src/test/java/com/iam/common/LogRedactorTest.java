package com.iam.common;

import java.util.UUID;

import ch.qos.logback.classic.spi.LoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxy;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

class LogRedactorTest {
    @Test
    void preservesOnlyTheServerRequestIdAndFixedCommandFields() {
        var http = new MockHttpServletRequest();
        UUID id = UUID.fromString("28051de4-33dd-42d1-831d-a46070809469");
        String clientId = "00000000-0000-4000-8000-a13812345678";
        http.addHeader("X-Request-Id", clientId);
        http.setAttribute(GlobalExceptionHandler.class.getName() + ".requestId", id);
        var event = new LoggingEvent();
        event.setMessage("private user text {}");
        event.setArgumentArray(new Object[]{
                LogSanitizer.CommandFailure.nodeAuditUnavailable(http, "org.move", "VERSION_CONFLICT")});
        event.setThrowableProxy(new ThrowableProxy(new IllegalStateException("phone=13812345678",
                new IllegalArgumentException("password=hidden"))));
        var sanitizer = new LogSanitizer();
        assertThat(sanitizer.convert(event))
                .startsWith("Node command audit unavailable for request " + id + " action=org.move reason=VERSION_CONFLICT")
                .contains("IllegalStateException", "IllegalArgumentException", "138****5678")
                .doesNotContain("13812345678", "hidden", "private user text", clientId);

        var spoof = new LoggingEvent();
        spoof.setArgumentArray(new Object[]{
                LogSanitizer.CommandFailure.nodeAuditUnavailable(http, "org.move\n" + clientId, "phone=13812345678")});
        assertThat(sanitizer.convert(spoof))
                .isEqualTo("Node command audit unavailable for request " + id + " action=unknown reason=UNKNOWN");
    }

    @Test
    void plainUuidOrRequestHeaderCannotOptIntoTrustedCommandLogging() {
        var clientId = UUID.fromString("00000000-0000-4000-8000-a13812345678");
        var http = new MockHttpServletRequest();
        http.addHeader("X-Request-Id", clientId.toString());
        var event = new LoggingEvent();
        event.setArgumentArray(new Object[]{LogSanitizer.CommandFailure.affiliationWriteFailed(http)});
        var sanitizer = new LogSanitizer();
        assertThat(GlobalExceptionHandler.requestId(http)).isNotEqualTo(clientId);
        assertThat(sanitizer.convert(event))
                .isEqualTo("Affiliation write failed for request " + GlobalExceptionHandler.requestId(http));

        var ordinary = new LoggingEvent();
        ordinary.setMessage("Node command failed for request {}");
        ordinary.setArgumentArray(new Object[]{clientId});
        assertThat(sanitizer.convert(ordinary)).contains("138****5678").doesNotContain(clientId.toString());
    }

    @Test
    void preservesTypedAlertRequestIdWhileRedactingExceptionsAndPlainMessages() {
        UUID requestId = UUID.fromString("28051de4-33dd-42d1-831d-a46070809469");
        var alert = new LogSanitizer.SensitiveAlert(LogSanitizer.SensitiveAction.INVITATION_WRITE,
                LogSanitizer.AlertRule.REPEATED_429, 3, 300, requestId);
        var event = new LoggingEvent();
        event.setArgumentArray(new Object[]{alert});
        event.setThrowableProxy(new ThrowableProxy(new IllegalStateException("phone=13812345678 invitation_url=hidden")));
        var sanitizer = new LogSanitizer();
        assertThat(sanitizer.convert(event))
                .startsWith("action=INVITATION_WRITE rule=REPEATED_429 threshold=3 windowSeconds=300 request_id=" + requestId)
                .contains("IllegalStateException", "138****5678").doesNotContain("13812345678", "hidden");

        var ordinary = new LoggingEvent();
        ordinary.setMessage("request_id=13812345678");
        assertThat(sanitizer.convert(ordinary)).isEqualTo("request_id=138****5678");
    }

    @Test
    void preservesDiagnostics() {
        String message = "Successfully applied migration V8 in 122 ms code=200 code=INVALID_TOKEN\n"
                + "Caused by: java.lang.IllegalStateException: 旧微信密钥引用未获允许\n"
                + "\tat com.iam.infrastructure.V8__encrypt_wechat_secrets.migrate(V8__encrypt_wechat_secrets.java:41)";
        assertThat(LogRedactor.redact(message)).isEqualTo(message);
    }

    @Test
    void filtersCredentialsInStructuredDataAndUrls() {
        String message = """
                {"newPassword":"hidden with \\"quotes\\"","wechat_app_secret":"hidden","count":2}
                wechat_app_secret_ciphertext=hidden IAM_WECHAT_KEK_V2=hidden refreshToken=hidden
                jdbc:postgresql://user:hidden@localhost/db?password=hidden&ssl=true
                {"invitation_url":"https://hidden/invite#invitation_token=hidden"}
                /oauth2/authorize?invitation_context=hidden&client_id=abc
                /login?code=hidden&binding_ticket=hidden&client_id=abc
                {"Cookie":"id=hidden; other=hidden","Authorization":"hidden"}
                Cookie: id=hidden; other=hidden
                Authorization: Bearer hidden
                Basic hidden
                phone=13812345678 openid=hidden
                {"consent_session_ref":"hidden","token_version":"hidden","binding_id":"hidden"}
                rejectedVersion=hidden consentSessionRef=hidden
                """;
        assertThat(LogRedactor.redact(message)).doesNotContain("hidden", "quotes", "13812345678")
                .contains("count", "localhost/db", "ssl=true", "client_id=abc", "138****5678");
    }

    @Test
    void filtersSmsFieldsAndFormattedNumbers() {
        String message = """
                {"phone":"+86 138 1234 5678","code":"003017","invitation_token":"invitation-value"}
                sms_code=730912 smsCode=001234 phone=+8612300000000 code=INVALID_CREDENTIALS
                """;
        assertThat(LogRedactor.redact(message)).contains("138****5678", "123****0000", "INVALID_CREDENTIALS")
                .doesNotContain("003017", "invitation-value", "730912", "001234", "12300000000");
    }

    @Test
    void filtersUnlabelledAndMultilineValues() {
        String message = """
                -----BEGIN PRIVATE KEY-----
                hidden
                -----END PRIVATE KEY-----
                Detail: Failing row contains (42, hidden).
                Parameters: hidden(String)
                eyJhidden.eyJhidden.hidden
                next line
                """;
        assertThat(LogRedactor.redact(message)).doesNotContain("hidden").contains("next line");
    }
}
