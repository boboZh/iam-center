package com.iam.auth;

import java.util.Map;
import java.util.UUID;

import com.iam.common.SessionDigest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.ActiveProfiles;

import static org.assertj.core.api.Assertions.assertThat;

@ActiveProfiles("test")
class SmsLoginIT extends WebAuthFixture {
    static final String SEND = "/api/auth/sms/send";
    static final String LOGIN = "/api/auth/login/sms";
    @Autowired MockSmsGateway gateway;

    String send(String cookie, String number) throws Exception {
        var response = post(SEND, cookie, Map.of("purpose", "LOGIN", "phone", " +86 " + number));
        assertThat(response.statusCode()).isEqualTo(204);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
        return gateway.take(number, SmsPurpose.LOGIN);
    }

    @Test
    void passwordlessAccountCanUseOnlyItsOwnFlowOnce() throws Exception {
        tenant("MEMBER", 0);
        jdbc.update("UPDATE iam_account SET password_hash=NULL WHERE account_id=?", account);
        String start = flows.start(parameters("business")).cookie();
        var body = Map.of("phone", phone, "code", send(start, phone));
        assertThat(post(LOGIN, flows.start(parameters("business")).cookie(), body).statusCode()).isEqualTo(401);
        assertThat(post(LOGIN, start, Map.of("phone", phone, "code", "abcdef")).statusCode()).isEqualTo(400);
        var result = post(LOGIN, start, body);
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(result.body()).isEqualTo("{\"next\":\"CONTINUE\"}");
        assertThat(cookie(result)).isNotEqualTo(start);
        assertThat(result.headers().firstValue("X-CSRF-Token")).contains(PortalSession.csrf(cookie(result)));
        assertThat(post(LOGIN, start, body).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForList("SELECT authentication_method FROM iam_sso_session WHERE account_id=? AND session_hash=?",
                String.class, account, SessionDigest.hash(cookie(result)))).containsExactly("SMS_CODE");
        assertThat(jdbc.queryForObject("SELECT password_hash IS NULL FROM iam_account WHERE account_id=?", Boolean.class, account)).isTrue();
        assertThat(jdbc.queryForList("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", UUID.class, account)).isEmpty();
    }

    @Test
    void verifiedUnknownPhoneDoesNotRegisterOrAcceptPendingInvitation() throws Exception {
        var number = Long.toString(PHONES.incrementAndGet());
        var tenant = tenantAdmin();
        var invitation = jdbc.queryForObject("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,inviter_account_id,token_hash)
                VALUES (?,?,?,?) RETURNING invitation_id
                """, UUID.class, tenant, number, account, SessionDigest.hash(number));
        String start = flows.start(parameters("business")).cookie();
        var body = Map.of("phone", number, "code", send(start, number));
        assertThat(post(LOGIN, start, body).statusCode()).isEqualTo(403);
        assertThat(post(LOGIN, start, body).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone=?", UUID.class, number)).isEmpty();
        assertThat(jdbc.queryForObject("SELECT status FROM iam_tenant_invitation WHERE invitation_id=?", String.class, invitation))
                .isEqualTo("PENDING");
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account_tenant WHERE tenant_id=?", UUID.class, tenant))
                .containsExactly(account);
    }

    @Test
    void noTenantConsumesTheCodeWithoutCreatingSso() throws Exception {
        String start = flows.start(parameters("business")).cookie();
        var body = Map.of("phone", phone, "code", send(start, phone));
        var denied = post(LOGIN, start, body);
        assertThat(denied.statusCode()).isEqualTo(403);
        assertThat(denied.body()).contains("NO_AVAILABLE_TENANT");
        assertThat(post(LOGIN, start, body).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_sso_session WHERE account_id=?", UUID.class, account)).isEmpty();
    }

    @Test
    void sendAndLoginRequireBusinessFlowAndStrictInputs() throws Exception {
        var input = Map.of("purpose", "LOGIN", "phone", phone);
        var body = Map.of("phone", phone, "code", "000000");
        for (var entry : java.util.List.of("tenant", "platform")) {
            var admin = flows.start(parameters(entry)).cookie();
            assertThat(post(SEND, admin, input).statusCode()).isEqualTo(403);
            assertThat(post(LOGIN, admin, body).statusCode()).isEqualTo(403);
        }
        var start = flows.start(parameters("business")).cookie();
        assertThat(post(SEND, start, Map.of("purpose", "LOGIN", "phone", phone, "account_id", account)).statusCode()).isEqualTo(400);
        assertThat(post(SEND, start, input).statusCode()).isEqualTo(204);
        var limited = post(SEND, start, input);
        assertThat(limited.statusCode()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).isPresent();
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
        assertThat(post(LOGIN, start, Map.of("phone", phone, "code", gateway.take(phone, SmsPurpose.LOGIN))).statusCode())
                .isEqualTo(401);
    }
}
