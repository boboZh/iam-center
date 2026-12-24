package com.iam;

import java.util.UUID;

import com.iam.common.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.flyway.enabled=false",
        "iam.outbox.retry-delay=PT1H",
        "iam.issuer=https://iam.test"
})
@AutoConfigureMockMvc
class IamApplicationTest {

    @Autowired
    MockMvc mvc;

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void consoleRedactsSensitiveValues(CapturedOutput output) {
        var log = LoggerFactory.getLogger(IamApplicationTest.class);
        UUID id = UUID.randomUUID();
        log.warn("password=pw-secret Authorization: Bearer abc.def.ghi rt={} code={}",
                "rt-secret", "code-secret");
        log.error("wechat={} {} {}", "wx-secret", id, ErrorCode.INVALID_TOKEN,
                new IllegalStateException("ticket-secret"));
        assertThat(output.getAll()).contains(id.toString(), "INVALID_TOKEN", "IllegalStateException")
                .doesNotContain("pw-secret", "abc.def.ghi", "rt-secret", "code-secret", "wx-secret", "ticket-secret");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void consoleKeepsMessagesAndSanitizesTheWholeExceptionChain(CapturedOutput output) {
        var log = LoggerFactory.getLogger(IamApplicationTest.class);
        log.info("Migration {} finished", 7);
        var cause = new IllegalStateException("旧微信密钥引用未获允许 client_secret=hiddenCause");
        cause.addSuppressed(new IllegalArgumentException("retry failed ticket=hiddenSuppressed"));
        log.error("Migration {} failed", 8, new RuntimeException("database error password=hiddenOuter", cause));
        assertThat(output.getAll()).contains("Migration 7 finished", "Migration 8 failed", "database error",
                        "Caused by: java.lang.IllegalStateException: 旧微信密钥引用未获允许",
                        "Suppressed: java.lang.IllegalArgumentException: retry failed",
                        "at com.iam.IamApplicationTest.consoleKeepsMessages", "at java.base/")
                .doesNotContain("hiddenCause", "hiddenSuppressed", "hiddenOuter");
    }

    @Test
    void fixedIssuerEnablesOidcDiscovery() throws Exception {
        mvc.perform(get("/.well-known/openid-configuration").header("Host", "untrusted.example"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("https://iam.test"))
                .andExpect(jsonPath("$.jwks_uri").value("https://iam.test/.well-known/jwks.json"))
                .andExpect(jsonPath("$.authorization_endpoint").value("https://iam.test/oauth2/authorize"))
                .andExpect(jsonPath("$.id_token_signing_alg_values_supported[0]").value("RS256"))
                .andExpect(jsonPath("$.subject_types_supported[0]").value("public"))
                .andExpect(jsonPath("$.response_types_supported[0]").value("code"))
                .andExpect(jsonPath("$.device_authorization_endpoint").doesNotExist())
                .andExpect(jsonPath("$.token_endpoint").value("https://iam.test/oauth2/token"));
    }

    @Test
    void discoveryDoesNotExposeOtherSasRoutes() throws Exception {
        for (String path : new String[]{"/oauth2/jwks"}) {
            mvc.perform(get(path)).andExpect(status().isUnauthorized());
        }
        mvc.perform(get("/oauth2/authorize")).andExpect(status().isBadRequest());
        mvc.perform(get("/oauth2/token")).andExpect(status().isUnauthorized());
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/oauth2/token"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @WithMockUser
    void exposesOpenApiAndMicrometerToAuthenticatedUsers() throws Exception {
        mvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.info.title").value("IAM Center"));
        mvc.perform(get("/actuator/metrics/jvm.memory.used"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("jvm.memory.used"));
    }
}
