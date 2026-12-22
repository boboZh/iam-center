package com.iam.infrastructure;

import java.security.GeneralSecurityException;

import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SigningKeyVerifierTest {
    @Test
    void rejectsInvalidPublicFieldsBeforeActivation() throws Exception {
        var verifier = new SigningKeyVerifier();
        var key = new RSAKeyGenerator(2048).keyID("a").generate().toPublicJWK();
        for (String field : new String[]{"kid", "kty", "n", "e"}) {
            var json = key.toJSONObject();
            json.remove(field);
            assertThatThrownBy(() -> verifier.publicKey("a", JSONObjectUtils.toJSONString(json)))
                    .isInstanceOf(GeneralSecurityException.class);
            for (Object bad : new Object[]{null, 1, " ", "A", "AA", "AQ==", "AB"}) {
                json.put(field, bad);
                assertThatThrownBy(() -> verifier.publicKey("a", JSONObjectUtils.toJSONString(json)))
                        .isInstanceOf(GeneralSecurityException.class);
            }
        }
        for (String field : new String[]{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}) {
            var json = key.toJSONObject();
            json.put(field, "hidden");
            assertThatThrownBy(() -> verifier.publicKey("a", JSONObjectUtils.toJSONString(json)))
                    .isInstanceOf(GeneralSecurityException.class);
        }
    }
}
