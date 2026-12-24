package com.iam.infrastructure;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.iam.common.BusinessException;
import com.iam.common.CredentialProperties;
import com.iam.common.ErrorCode;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.stereotype.Component;

@Component
public final class WechatSecrets {
    private static final int NONCE_BYTES = 12;
    private final SecureRandom random = new SecureRandom();
    private final ConfigurableEnvironment environment;

    public WechatSecrets(ConfigurableEnvironment environment) {
        this.environment = environment;
    }

    public record Encrypted(String ciphertext, int version) {
        @Override public String toString() { return "Encrypted[REDACTED]"; }
    }

    public Encrypted encrypt(String clientId, String appId, String secret) {
        try {
            int version = Integer.parseInt(environment.getProperty("IAM_WECHAT_KEK_VERSION", "1"));
            byte[] nonce = new byte[NONCE_BYTES];
            random.nextBytes(nonce);
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, version, nonce, clientId, appId);
            byte[] sealed = cipher.doFinal(secret.getBytes(StandardCharsets.UTF_8));
            byte[] payload = ByteBuffer.allocate(nonce.length + sealed.length).put(nonce).put(sealed).array();
            return new Encrypted(Base64.getEncoder().encodeToString(payload), version);
        } catch (GeneralSecurityException | IllegalArgumentException | IllegalStateException failure) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    public String decrypt(String clientId, String appId, Encrypted value) {
        try {
            byte[] payload = Base64.getDecoder().decode(value.ciphertext());
            if (payload.length <= NONCE_BYTES + 16) throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            byte[] nonce = new byte[NONCE_BYTES];
            ByteBuffer.wrap(payload).get(nonce);
            Cipher cipher = cipher(Cipher.DECRYPT_MODE, value.version(), nonce, clientId, appId);
            return new String(cipher.doFinal(payload, NONCE_BYTES, payload.length - NONCE_BYTES), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException | IllegalStateException failure) {
            throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
        }
    }

    private Cipher cipher(int mode, int version, byte[] nonce, String clientId, String appId)
            throws GeneralSecurityException {
        if (version < 1) throw new IllegalArgumentException();
        String name = version == 1 ? "IAM_WECHAT_KEK" : "IAM_WECHAT_KEK_V" + version;
        String encoded = CredentialProperties.randomValue(environment, name);
        if (CredentialProperties.find(environment, "IAM_JWK_KEK").filter(encoded::equals).isPresent()) {
            throw new IllegalStateException();
        }
        var key = new SecretKeySpec(Base64.getUrlDecoder().decode(encoded), "AES");
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, nonce));
        // client_id 格式固定，AppID 作为最后一段，避免拼接歧义。
        cipher.updateAAD(("wechat:" + version + ":" + clientId + ":" + appId).getBytes(StandardCharsets.UTF_8));
        return cipher;
    }
}
