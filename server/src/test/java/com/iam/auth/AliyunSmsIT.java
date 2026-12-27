package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import com.aliyun.dysmsapi20170525.Client;
import com.aliyun.dysmsapi20170525.models.SendSmsRequest;
import com.aliyun.dysmsapi20170525.models.SendSmsResponse;
import com.aliyun.dysmsapi20170525.models.SendSmsResponseBody;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountPasswordPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** 使用正式网关和完整 Portal 流程，仅替换出站 SDK 客户端。 */
@ActiveProfiles("prod")
@TestPropertySource(properties = {
        "IAM_SMS_ALIYUN_ENABLED=true", "IAM_SMS_ALIYUN_ENDPOINT=dysmsapi.aliyuncs.com",
        "IAM_SMS_ALIYUN_ACCESS_KEY_ID=example", "IAM_SMS_ALIYUN_ACCESS_KEY_SECRET=example",
        "IAM_SMS_ALIYUN_TEMPLATE_CODE=SMS_123", "IAM_SMS_ALIYUN_SIGN_NAME=测试签名"})
@ExtendWith(OutputCaptureExtension.class)
class AliyunSmsIT extends WebAuthFixture {
    @MockitoBean(enforceOverride = true) Client client;
    private static final String SEND = "/api/auth/sms/send";

    private String send(String cookie, Map<String, String> body) throws Exception {
        var delivered = new AtomicReference<String>();
        when(client.sendSmsWithOptions(any(), any())).thenAnswer(call -> {
            SendSmsRequest request = call.getArgument(0);
            assertThat(request.getPhoneNumbers()).isEqualTo(phone);
            assertThat(request.getSignName()).isEqualTo("测试签名");
            assertThat(request.getTemplateCode()).isEqualTo("SMS_123");
            delivered.set(json.readTree(request.getTemplateParam()).get("code").textValue());
            return new SendSmsResponse().setStatusCode(200).setBody(new SendSmsResponseBody().setCode("OK"));
        });
        assertThat(post(SEND, cookie, body).statusCode()).isEqualTo(204);
        verify(client).sendSmsWithOptions(any(), any());
        assertThat(delivered.get()).matches("[0-9]{6}");
        return delivered.get();
    }

    @Test
    void loginCreatesSmsSession() throws Exception {
        tenant("MEMBER", 0);
        String start = flows.start(parameters("business")).cookie();
        String code = send(start, Map.of("purpose", "LOGIN", "phone", "+86 " + phone));
        var result = post("/api/auth/login/sms", start, Map.of("phone", phone, "code", code));
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT authentication_method FROM iam_sso_session WHERE account_id=?",
                String.class, account)).isEqualTo("SMS_CODE");
    }

    @Test
    void invitationRequiresConfirmationThenCreatesPasswordlessMember() throws Exception {
        UUID tenant = tenantAdmin();
        String token = UUID.randomUUID().toString();
        var now = Timestamp.from(clock.instant());
        jdbc.update("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,inviter_account_id,token_hash,created_at,updated_at)
                VALUES (?,?,?,?,?,?)
                """, tenant, phone, account, SessionDigest.hash(token), now, now);
        var visitor = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + PortalContextController.PATH))
                .header("X-Portal-Page", "invitation").build(), HttpResponse.BodyHandlers.ofString());
        String guest = cookie(visitor);
        String code = send(guest, Map.of("purpose", "ACCEPT_INVITATION", "invitation_token", token));
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account WHERE phone=?", Integer.class, phone)).isZero();
        assertThat(post("/api/invitations/accept", guest,
                Map.of("invitation_token", token, "code", code, "confirm", true)).statusCode()).isEqualTo(200);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                WHERE a.phone=? AND a.password_hash IS NULL AND m.tenant_id=? AND m.iam_role='MEMBER'
                  AND i.status='ACCEPTED' AND i.accepted_account_id=a.account_id
                """, Integer.class, phone, tenant)).isOne();
    }

    @Test
    void firstPasswordUsesOwnNumber() throws Exception {
        tenant("MEMBER", 0);
        jdbc.update("UPDATE iam_account SET password_hash=NULL WHERE account_id=?", account);
        String session = portal.create(account, 1, Instant.MAX, PortalFlowStore.Source.SMS_CODE).cookie();
        String code = send(session, Map.of("purpose", "SET_PASSWORD"));
        String replacement = AccountPasswordPolicy.PERSONAL.generate();
        assertThat(post("/api/auth/password/set", session, Map.of("code", code, "new_password", replacement))
                .statusCode()).isEqualTo(204);
        assertThat(login("business", phone, replacement).statusCode()).isEqualTo(200);
    }

    @Test
    void recoveryReplacesPreviousPassword() throws Exception {
        tenant("MEMBER", 0);
        String start = flows.start(parameters("business")).cookie();
        String code = send(start, Map.of("purpose", "RESET_PASSWORD", "phone", phone));
        String replacement = AccountPasswordPolicy.PERSONAL.generate();
        assertThat(post("/api/auth/password/reset-by-sms", start,
                Map.of("phone", phone, "code", code, "new_password", replacement)).statusCode()).isEqualTo(204);
        assertThat(login("business", phone, password).statusCode()).isEqualTo(401);
        assertThat(login("business", phone, replacement).statusCode()).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {"timeout", "unknown", "isv.SMS_SIGNATURE_ILLEGAL", "isv.BUSINESS_LIMIT_CONTROL", "isv.SMS_TEMPLATE_ILLEGAL", "empty", "http"})
    void failedSendNeverActivatesCodeOrBlocksPassword(String failure, CapturedOutput logs) throws Exception {
        tenant("MEMBER", 0);
        String start = flows.start(parameters("business")).cookie();
        var attempted = new AtomicReference<String>();
        when(client.sendSmsWithOptions(any(), any())).thenAnswer(call -> {
            SendSmsRequest request = call.getArgument(0);
            attempted.set(json.readTree(request.getTemplateParam()).get("code").textValue());
            String sensitive = "upstream-private-" + phone + request.getTemplateParam();
            if (failure.equals("timeout")) throw new java.net.SocketTimeoutException(sensitive);
            if (failure.equals("empty")) return new SendSmsResponse().setStatusCode(200);
            boolean httpError = failure.equals("http");
            return new SendSmsResponse().setStatusCode(httpError ? 500 : 200).setBody(
                    new SendSmsResponseBody().setCode(failure.equals("unknown") ? sensitive : httpError ? "OK" : failure).setMessage(sensitive));
        });
        var input = Map.of("purpose", "LOGIN", "phone", phone);
        var response = post(SEND, start, input);
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.body()).contains("AUTH_STATE_UNAVAILABLE").doesNotContain(phone, attempted.get(), "upstream-private");
        assertThat(post(SEND, start, input).statusCode()).isEqualTo(429);
        verify(client).sendSmsWithOptions(any(), any());
        assertThat(post("/api/auth/login/sms", start, Map.of("phone", phone, "code", attempted.get()))
                .statusCode()).isEqualTo(401);
        assertThat(post("/api/auth/login", start, Map.of("identifier", phone, "password", password))
                .statusCode()).isEqualTo(200);
        String reason = switch (failure) {
            case "timeout" -> "timeout_or_interrupt";
            case "empty" -> "missing_body";
            case "http" -> "http_error";
            case "isv.SMS_SIGNATURE_ILLEGAL" -> "signature_rejected";
            case "isv.BUSINESS_LIMIT_CONTROL" -> "rate_limited";
            case "isv.SMS_TEMPLATE_ILLEGAL" -> "template_rejected";
            default -> "provider_rejected";
        };
        assertThat(logs.getAll()).contains("reason=" + reason, "stage=gateway_send")
                .doesNotContain(phone, "upstream-private", "TemplateParam");
    }
}
