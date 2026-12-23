package com.iam.auth;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateTransactions;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentMatchers;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class PortalSessionTest {
    private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
    private final String cookie = UUID.randomUUID().toString();

    private MockHttpServletRequest request(String origin) {
        var request = new MockHttpServletRequest();
        request.setCookies(new Cookie(PortalSession.COOKIE, cookie));
        request.addHeader("Origin", origin);
        request.addHeader("X-CSRF-Token", PortalSession.csrf(cookie));
        return request;
    }

    @ParameterizedTest
    @CsvSource({
            "https://[2001:0DB8:0:0:0:0:0:1]:443/portal, https://[2001:db8::1]",
            "https://[0:0:0:0:0:0:0:1]:8443, https://[::1]:8443",
            "https://[::ffff:192.0.2.1], https://[::ffff:c000:201]",
            "https://IAM.Test:443/portal, https://iam.test",
            "https://IAM.Test:8443/portal, https://iam.test:8443"
    })
    void matchesBrowserOriginForConfiguredIssuer(String issuer, String origin) {
        var portal = new PortalSession(jdbc, Clock.systemUTC(), mock(AccountAccessService.class),
                mock(AuthStateTransactions.class), issuer);
        var identity = new PortalSession.Identity(UUID.randomUUID(), 1, SessionDigest.hash(cookie));
        when(jdbc.query(anyString(), ArgumentMatchers.<RowMapper<PortalSession.Identity>>any(), any(Object[].class)))
                .thenReturn(List.of(identity));
        assertThat(portal.authenticate(request(origin))).isEqualTo(identity);
    }

    @ParameterizedTest
    @CsvSource({
            "https://[2001:db8::1], https://[2001:db8::2]",
            "https://[::1]:8443, https://[::1]",
            "https://IAM.Test:443, https://other.test",
            "https://IAM.Test:443, https://iam.test:8443",
            "https://IAM.Test:8443, https://iam.test",
            "https://IAM.Test:443, https://IAM.Test:443"
    })
    void rejectsCrossOriginOrNonCanonicalRequestHeader(String issuer, String origin) {
        var portal = new PortalSession(jdbc, Clock.systemUTC(), mock(AccountAccessService.class),
                mock(AuthStateTransactions.class), issuer);
        assertThatThrownBy(() -> portal.authenticate(request(origin)))
                .isInstanceOf(BusinessException.class).hasMessage("ACCESS_DENIED");
        verifyNoInteractions(jdbc);
    }
}
