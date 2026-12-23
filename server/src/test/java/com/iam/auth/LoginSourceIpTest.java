package com.iam.auth;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class LoginSourceIpTest {
    private final LoginSourceIp source = new LoginSourceIp("192.0.2.1, 2001:db8::1");

    @Test
    void directPeersIgnoreAllForwardingHeaders() {
        var request = request("192.0.2.10", "203.0.113.7", "invalid");
        assertThat(source.resolve(request)).isEqualTo("192.0.2.10");
        assertThat(new LoginSourceIp("").resolve(request("192.0.2.1", "203.0.113.7"))).isEqualTo("192.0.2.1");
    }

    @Test
    void normalizesBothProxyAndClientAddresses() {
        var request = request("2001:0DB8:0:0:0:0:0:1", "2001:DB8:0:0:0:0:0:CAFE");
        assertThat(source.resolve(request)).isEqualTo("2001:db8::cafe");
        assertThat(source.resolve(request("2001:db8::cafe"))).isEqualTo(source.resolve(request));
        assertThat(source.resolve(request("192.0.2.1", "203.0.113.7"))).isEqualTo("203.0.113.7");
        assertThat(source.resolve(request("192.0.2.1", "2001:db8::192.0.2.1"))).isEqualTo("2001:db8::c000:201");
    }

    @Test
    void trustedPeerRequiresExactlyOneHeaderEvenWhenValuesAgree() {
        assertInvalid(request("192.0.2.1"));
        assertInvalid(request("192.0.2.1", "203.0.113.7", "203.0.113.7"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "203.0.113.7, 198.51.100.1", "localhost", "127.1", "127.00.0.1",
            "256.1.1.1", "192.0.2.2:80", "2001::db8::1", "[::1]", "fe80::1%eth0", "::1/128"})
    void trustedPeerCannotSupplyAnInvalidLiteral(String header) {
        assertInvalid(request("192.0.2.1", header));
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "192.0.2.0/24", "192.0.2.1,", "192.0.2.1, ,::1", "*", "fe80::1%eth0"})
    void invalidConfigurationFailsAtStartup(String value) {
        assertThatIllegalArgumentException().isThrownBy(() -> new LoginSourceIp(value));
    }

    private void assertInvalid(MockHttpServletRequest request) {
        assertThatThrownBy(() -> source.resolve(request)).isInstanceOfSatisfying(BusinessException.class,
                error -> assertThat(error.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
    }

    private MockHttpServletRequest request(String peer, String... realIps) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(peer);
        request.addHeader("Forwarded", "for=198.51.100.2");
        request.addHeader("X-Forwarded-For", "198.51.100.3");
        for (String ip : realIps) request.addHeader("X-Real-IP", ip);
        return request;
    }
}
