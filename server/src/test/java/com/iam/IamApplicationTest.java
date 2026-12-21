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
        "spring.security.oauth2.authorizationserver.client.test.registration.client-id=test",
        "spring.security.oauth2.authorizationserver.client.test.registration.client-authentication-methods=none",
        "spring.security.oauth2.authorizationserver.client.test.registration.authorization-grant-types=authorization_code",
        "spring.security.oauth2.authorizationserver.client.test.registration.redirect-uris=http://127.0.0.1/callback",
        "spring.security.oauth2.authorizationserver.client.test.registration.scopes=openid",
        "spring.security.oauth2.authorizationserver.client.test.require-proof-key=true"
})
@AutoConfigureMockMvc
class IamApplicationTest {

    @Autowired
    MockMvc mvc;

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void consoleOnlyEmitsSafeFields(CapturedOutput output) {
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
    void configuredClientEnablesOidcDiscovery() throws Exception {
        mvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_endpoint").value("http://localhost/oauth2/token"));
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
