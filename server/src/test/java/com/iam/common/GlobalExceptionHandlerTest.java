package com.iam.common;

import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.ErrorResponseException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.aMapWithSize;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class GlobalExceptionHandlerTest {
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new Probe())
            .setControllerAdvice(new GlobalExceptionHandler()).build();

    @RestController
    static class Probe {
        record Input(@NotBlank String username) {}

        @PostMapping("/input")
        Input input(@Valid @RequestBody Input input) {
            return input;
        }

        @GetMapping("/failure")
        void failure(@RequestParam ErrorCode code) {
            throw switch (code) {
                case RATE_LIMITED -> BusinessException.rateLimited(17);
                case UNBOUND_EXTERNAL_IDENTITY -> BusinessException.unbound("test-ticket");
                default -> new BusinessException(code);
            };
        }

        @GetMapping("/limited")
        void limited(@RequestParam String delay) {
            var failure = new ErrorResponseException(HttpStatus.TOO_MANY_REQUESTS);
            failure.getHeaders().set("Retry-After", delay);
            throw failure;
        }

        @GetMapping("/unexpected")
        void unexpected(HttpServletRequest request) {
            request.setAttribute("audit", GlobalExceptionHandler.requestId(request));
            throw new IllegalStateException("secret-detail");
        }
    }

    @ParameterizedTest
    @EnumSource(ErrorCode.class)
    void stableErrors(ErrorCode code) throws Exception {
        var result = mvc.perform(get("/failure").param("code", code.name()))
                .andExpect(status().is(code.status().value()))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value(code.name()))
                .andExpect(jsonPath("$.message").isNotEmpty())
                .andExpect(jsonPath("$.request_id").isNotEmpty());
        if (code == ErrorCode.UNBOUND_EXTERNAL_IDENTITY) {
            result.andExpect(jsonPath("$", aMapWithSize(5)))
                    .andExpect(jsonPath("$.binding_ticket").value("test-ticket"))
                    .andExpect(jsonPath("$.expires_in").value(300));
        } else {
            result.andExpect(jsonPath("$", aMapWithSize(3)));
        }
        if (code == ErrorCode.RATE_LIMITED) {
            result.andExpect(header().string("Retry-After", "17"));
        } else {
            result.andExpect(header().doesNotExist("Retry-After"));
        }
    }

    @Test
    void frameworkRateLimitRetainsOnlyValidSeconds() throws Exception {
        mvc.perform(get("/limited").param("delay", "45")).andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "45"));
        mvc.perform(get("/limited").param("delay", "invalid")).andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "1"));
    }

    @Test
    void specialErrorsRequireMetadata() {
        assertThrows(IllegalArgumentException.class, () -> BusinessException.rateLimited(0));
        assertThrows(IllegalArgumentException.class, () -> BusinessException.rateLimited(Long.MAX_VALUE));
        assertThrows(IllegalArgumentException.class, () -> BusinessException.unbound(" "));
        assertThrows(IllegalArgumentException.class, () -> new BusinessException(ErrorCode.RATE_LIMITED));
        var unbound = BusinessException.unbound("test-ticket");
        assertThat(unbound.toString()).doesNotContain("test-ticket");
        assertThat(ApiError.of(unbound, UUID.randomUUID()).toString()).doesNotContain("test-ticket");
    }

    @Test
    void mvcFailuresAndSuccess() throws Exception {
        for (String body : new String[]{"{\"secret-detail\":", "{\"username\":\" \"}"}) {
            mvc.perform(post("/input").contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"))
                    .andExpect(content().string(not(containsString("secret-detail"))));
        }
        mvc.perform(get("/failure")).andExpect(status().isBadRequest());
        mvc.perform(get("/failure").param("code", "secret-detail")).andExpect(status().isBadRequest())
                .andExpect(content().string(not(containsString("secret-detail"))));
        mvc.perform(get("/missing")).andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("NOT_FOUND"));
        mvc.perform(post("/input").contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"amy\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$", aMapWithSize(1)))
                .andExpect(jsonPath("$.username").value("amy"));
    }

    @Test
    void unexpectedFailureUsesAuditIdAndHidesDetails() throws Exception {
        var result = mvc.perform(get("/unexpected").header("X-Request-Id", "secret-detail"))
                .andExpect(status().isInternalServerError()).andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(content().string(not(containsString("secret-detail")))).andReturn();
        assertThat(result.getResponse().getContentAsString())
                .contains(result.getRequest().getAttribute("audit").toString());
    }
}
