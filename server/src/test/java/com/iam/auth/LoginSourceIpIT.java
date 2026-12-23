package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = "iam.login.trusted-proxies=127.0.0.1,::1")
class LoginSourceIpIT extends LoginSourceIpFixture {
    @Test
    void oneProxyKeepsIndependentClientWindows() throws Exception {
        tenant("MEMBER", 0);
        for (int i = 0; i < 6; i++) {
            assertThat(attempt("unknown_" + i, "wrong", "2001:db8::1").statusCode()).isEqualTo(401);
        }
        assertThat(attempt(phone, password, "2001:0DB8:0:0:0:0:0:1").statusCode()).isEqualTo(429);
        assertThat(attempt(phone, password, "192.0.2.2").statusCode()).isEqualTo(200);
    }

    @Test
    void changingClientIpDoesNotResetAccountWindow() throws Exception {
        tenant("MEMBER", 0);
        for (int i = 1; i <= 5; i++) {
            assertThat(attempt(phone, "wrong", "192.0.2." + i).statusCode()).isEqualTo(401);
        }
        var denied = attempt(phone, password, "192.0.2.6");
        assertThat(denied.statusCode()).isEqualTo(429);
        assertThat(denied.headers().firstValue("Retry-After")).isPresent();
    }

    @Test
    void malformedProxyRequestsFailBeforeCountingPasswords() throws Exception {
        assertInvalid(attempt(phone, "wrong"));
        assertInvalid(attempt(phone, "wrong", "invalid"));
        assertInvalid(attempt(phone, "wrong", "192.0.2.1, 192.0.2.2"));
        assertInvalid(attempt(phone, "wrong", "192.0.2.1", "192.0.2.2"));
        assertThat(redis.keys("iam:limit:login:ip:*")).isEmpty();
    }

    private void assertInvalid(HttpResponse<String> response) throws Exception {
        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(json.readTree(response.body()).path("code").asText()).isEqualTo("INVALID_REQUEST");
    }
}

@TestPropertySource(properties = "iam.login.trusted-proxies=")
class DirectLoginSourceIpIT extends LoginSourceIpFixture {
    @Test
    void forgedHeadersCannotSplitTheDirectPeerWindow() throws Exception {
        tenant("MEMBER", 0);
        for (int i = 1; i <= 6; i++) {
            assertThat(attempt("unknown_" + i, "wrong", "192.0.2." + i).statusCode()).isEqualTo(401);
        }
        assertThat(attempt(phone, password, "192.0.2.7").statusCode()).isEqualTo(429);
    }
}

abstract class LoginSourceIpFixture extends WebAuthFixture {
    HttpResponse<String> attempt(String identifier, String secret, String... realIps) throws Exception {
        String cookie = flows.start(parameters("business")).cookie();
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/login"))
                .header("Cookie", PortalSession.COOKIE + "=" + cookie).header("Origin", "https://iam.test")
                .header("X-CSRF-Token", PortalSession.csrf(cookie)).header("Content-Type", "application/json");
        for (String ip : realIps) request.header("X-Real-IP", ip);
        String forwarded = realIps.length == 0 ? "192.0.2.100" : realIps[0];
        request.header("X-Forwarded-For", forwarded).header("Forwarded", "for=" + forwarded);
        String body = json.writeValueAsString(Map.of("identifier", identifier, "password", secret));
        return http.send(request.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }
}
