package com.iam.token;

import java.io.ByteArrayInputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.common.ApiError;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.accept.ContentNegotiationManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuthStateControllerTest {
    private final AuthStateLookup lookup = mock(AuthStateLookup.class);
    private final AuthStateLookup.Context context = new AuthStateLookup.Context(
            UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), "FORM", UUID.randomUUID());
    private final String body = """
            {"accountId":"%s","tenantId":"%s","membershipId":"%s","productCode":"FORM","sid":"%s"}
            """.formatted(context.account(), context.tenant(), context.membership(), context.sid());
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(
                    new AuthStateController(lookup, new ContentNegotiationManager()))
            .setControllerAdvice(new GlobalExceptionHandler())
            .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
            .defaultRequest(post(AuthStateLookup.PATH).contentType(MediaType.APPLICATION_JSON)
                    .requestAttr(ApiError.class.getName(), MediaType.APPLICATION_JSON))
            .build();

    @BeforeEach
    void authenticateService() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(context.product(), null, List.of()));
    }

    @AfterEach
    void clearAuthentication() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void fallsBackToUtf8ForMixedAccept() throws Exception {
        when(lookup.read(context)).thenReturn(Map.of("account", "{\"version\":2}"));
        mvc.perform(post(AuthStateLookup.PATH).content(body)
                        .header(HttpHeaders.ACCEPT, "application/json;charset=UTF-16LE, application/json;q=0.9"))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(content().bytes("{\"account\":{\"version\":2}}".getBytes(StandardCharsets.UTF_8)));
        verify(lookup).read(context);
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json;charset=UTF-16LE", "application/json;charset=UTF-16LE, application/json;q=0"})
    void rejectsUnacceptableResponseBeforeLookup(String accept) throws Exception {
        mvc.perform(post(AuthStateLookup.PATH).content(body).header(HttpHeaders.ACCEPT, accept))
                .andExpect(status().isNotAcceptable())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        verifyNoInteractions(lookup);
    }

    @Test
    void acceptsUtf8Bom() throws Exception {
        mvc.perform(post(AuthStateLookup.PATH).contentType("application/json;charset=UTF-8")
                        .content(("\uFEFF" + body).getBytes(StandardCharsets.UTF_8)))
                .andExpect(status().isOk());
        verify(lookup).read(context);
    }

    @Test
    void distinguishesMissingBodyFromWhitespaceOrBomOnly() throws Exception {
        mvc.perform(post(AuthStateLookup.PATH))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
        reject(MediaType.APPLICATION_JSON_VALUE, " \t\r\n".getBytes(StandardCharsets.UTF_8));
        reject(MediaType.APPLICATION_JSON_VALUE, "\uFEFF".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void acceptsReorderedFieldsAndLongWhitespace() throws Exception {
        String reordered = """
                {"sid":"%s",%s"productCode":"FORM","tenantId":"%s","membershipId":"%s","accountId":"%s"}
                """.formatted(context.sid(), " \t\r\n".repeat(16384), context.tenant(), context.membership(), context.account());
        mvc.perform(post(AuthStateLookup.PATH).content(reordered)).andExpect(status().isOk());
        verify(lookup).read(context);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"", "{\"accountId\":\"", "{\"productCode\":\""})
    void stopsReadingOversizedNamesAndValuesEarly(String prefix) {
        var controller = new AuthStateController(lookup, new ContentNegotiationManager());
        var stream = new ByteArrayInputStream((prefix + "A".repeat(1024 * 1024)).getBytes(StandardCharsets.UTF_8));
        var error = assertThrows(BusinessException.class, () -> controller.read(
                context.product(), MediaType.APPLICATION_JSON, stream, new MockHttpServletRequest()));
        assertThat(error.code()).isEqualTo(ErrorCode.INVALID_AUTH_STATE_REQUEST);
        assertThat(stream.available()).isGreaterThan(512 * 1024);
        verifyNoInteractions(lookup);
    }

    @Test
    void rejectsRepeatedValidFieldsExtraFieldsMissingFieldsAndNonStrings() throws Exception {
        reject(MediaType.APPLICATION_JSON_VALUE, body.replace("{", "{\"productCode\":\"FORM\",")
                .getBytes(StandardCharsets.UTF_8));
        reject(MediaType.APPLICATION_JSON_VALUE, body.replace("{", "{\"extra\":\"x\",").getBytes(StandardCharsets.UTF_8));
        reject(MediaType.APPLICATION_JSON_VALUE, body.replace("\"productCode\":\"FORM\",", "")
                .getBytes(StandardCharsets.UTF_8));
        reject(MediaType.APPLICATION_JSON_VALUE, body.replace("\"FORM\"", "123").getBytes(StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @ValueSource(strings = {"UTF-16LE", "UTF-16BE", "UTF-16", "UTF-32LE", "UTF-32BE"})
    void rejectsNonUtf8BytesBeforeLookup(String charset) throws Exception {
        reject(MediaType.APPLICATION_JSON_VALUE, body.getBytes(Charset.forName(charset)));
    }

    @Test
    void rejectsIncompatibleCharsetEvenForUtf8Bytes() throws Exception {
        reject("application/json;charset=UTF-16LE", body.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void rejectsMalformedUtf8DuplicateKeysAndTrailingTokens() throws Exception {
        byte[] invalid = body.getBytes(StandardCharsets.UTF_8);
        invalid[invalid.length - 1] = (byte) 0xFF;
        reject(MediaType.APPLICATION_JSON_VALUE, invalid);
        reject(MediaType.APPLICATION_JSON_VALUE, body.replace("{", "{\"sid\":null,").getBytes(StandardCharsets.UTF_8));
        reject(MediaType.APPLICATION_JSON_VALUE, (body + "{}").getBytes(StandardCharsets.UTF_8));
    }

    private void reject(String contentType, byte[] bytes) throws Exception {
        mvc.perform(post(AuthStateLookup.PATH).contentType(contentType).content(bytes))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_AUTH_STATE_REQUEST"));
        verifyNoInteractions(lookup);
    }
}
