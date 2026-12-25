package com.iam.auth;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import com.iam.common.BusinessException;
import com.iam.common.CredentialProperties;
import com.iam.common.ErrorCode;
import org.springframework.core.env.ConfigurableEnvironment;

/** 低熵标识和短码使用带密钥的摘要，调用处按用途区分前缀。 */
final class AuthDigest {
    private AuthDigest() {}

    static String hmac(ConfigurableEnvironment environment, String value) {
        try {
            byte[] secret = java.util.Base64.getUrlDecoder().decode(CredentialProperties.randomValue(environment, "IAM_JWK_KEK"));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException | IllegalStateException invalidConfiguration) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }
}
