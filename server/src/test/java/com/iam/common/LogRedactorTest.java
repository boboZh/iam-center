package com.iam.common;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LogRedactorTest {
    @Test
    void preservesDiagnostics() {
        String message = "Successfully applied migration V8 in 122 ms code=200 code=INVALID_TOKEN\n"
                + "Caused by: java.lang.IllegalStateException: 旧微信密钥引用未获允许\n"
                + "\tat com.iam.infrastructure.V8__encrypt_wechat_secrets.migrate(V8__encrypt_wechat_secrets.java:41)";
        assertThat(LogRedactor.redact(message)).isEqualTo(message);
    }

    @Test
    void filtersCredentialsInStructuredDataAndUrls() {
        String message = """
                {"newPassword":"hidden with \\"quotes\\"","wechat_app_secret":"hidden","count":2}
                wechat_app_secret_ciphertext=hidden IAM_WECHAT_KEK_V2=hidden refreshToken=hidden
                jdbc:postgresql://user:hidden@localhost/db?password=hidden&ssl=true
                /login?code=hidden&binding_ticket=hidden&client_id=abc
                {"Cookie":"id=hidden; other=hidden","Authorization":"hidden"}
                Cookie: id=hidden; other=hidden
                Authorization: Bearer hidden
                Basic hidden
                phone=13812345678 openid=hidden
                """;
        assertThat(LogRedactor.redact(message)).doesNotContain("hidden", "quotes", "13812345678")
                .contains("count", "localhost/db", "ssl=true", "client_id=abc", "138****5678");
    }

    @Test
    void filtersSmsFieldsAndFormattedNumbers() {
        String message = """
                {"phone":"+86 138 1234 5678","code":"003017","invitation_token":"invitation-value"}
                sms_code=730912 smsCode=001234 phone=+8612300000000 code=INVALID_CREDENTIALS
                """;
        assertThat(LogRedactor.redact(message)).contains("138****5678", "123****0000", "INVALID_CREDENTIALS")
                .doesNotContain("003017", "invitation-value", "730912", "001234", "12300000000");
    }

    @Test
    void filtersUnlabelledAndMultilineValues() {
        String message = """
                -----BEGIN PRIVATE KEY-----
                hidden
                -----END PRIVATE KEY-----
                Detail: Failing row contains (42, hidden).
                Parameters: hidden(String)
                eyJhidden.eyJhidden.hidden
                next line
                """;
        assertThat(LogRedactor.redact(message)).doesNotContain("hidden").contains("next line");
    }
}
