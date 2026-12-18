package com.iam.client;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIdsTest {
    @Test
    void businessIdsUseIndependentCompactLowercaseUuidV4() {
        String id = ClientIds.newBusinessClientId();
        assertThat(id).matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")
                .isNotEqualTo(ClientIds.ADMIN_WEB)
                .isNotEqualTo(ClientIds.newBusinessClientId());
    }
}
