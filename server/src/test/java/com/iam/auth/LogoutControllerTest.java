package com.iam.auth;

import java.util.UUID;

import com.iam.audit.SecurityAudit;
import com.iam.common.GlobalExceptionHandler;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class LogoutControllerTest {
    private final RefreshTokenStore sessions = mock(RefreshTokenStore.class);
    private final AccessTokenVerifier tokens = mock(AccessTokenVerifier.class);
    private final PortalSession portal = mock(PortalSession.class);
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(
                    new LogoutController(sessions, tokens, portal, mock(SecurityAudit.class)))
            .setControllerAdvice(new GlobalExceptionHandler())
            .build();

    @ParameterizedTest
    @CsvSource({
            "/api/auth/logout, bearer",
            "/api/auth/logout, bEaReR",
            "/api/auth/logout-all, bearer",
            "/api/auth/logout-all, bEaReR"
    })
    void lowercaseInitialIsRejectedBeforeVerification(String path, String scheme) throws Exception {
        mvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, scheme + " test-token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
        verifyNoInteractions(tokens, sessions, portal);
    }

    @ParameterizedTest
    @ValueSource(strings = {LogoutController.PATH, LogoutController.ALL})
    void exactBearerPrefixPassesTokenToVerifier(String path) throws Exception {
        var claims = mock(AccessTokenVerifier.Claims.class);
        when(claims.actor()).thenReturn(UUID.randomUUID());
        when(claims.sid()).thenReturn(UUID.randomUUID());
        when(tokens.verifyForAudit("test-token")).thenReturn(claims);

        mvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, "Bearer test-token"))
                .andExpect(status().isNoContent());
        verify(tokens).verifyForAudit("test-token");
        if (path.equals(LogoutController.ALL)) {
            verify(sessions).logoutAll(claims);
        } else {
            verify(sessions).logout(claims);
        }
        verifyNoMoreInteractions(sessions);
    }
}
