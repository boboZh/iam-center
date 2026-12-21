package com.iam.infrastructure;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.ParseException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import org.springframework.stereotype.Component;

/** 激活前从待入库的公钥 JSON 和私钥密文恢复密钥对，验证 RS256 签名。 */
@Component
class SigningKeyVerifier {
    static final int NONCE_LENGTH = 12;

    void verify(String kid, String publicJwk, byte[] ciphertext, byte[] kek)
            throws GeneralSecurityException, JOSEException, ParseException {
        RSAKey jwk = RSAKey.parse(publicJwk);
        if (kid.isBlank() || !kid.equals(jwk.getKeyID()) || jwk.isPrivate()) {
            throw new GeneralSecurityException("引导公钥标识不匹配或包含私钥");
        }
        var publicKey = jwk.toRSAPublicKey();
        byte[] challenge = kid.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"),
                new GCMParameterSpec(128, ciphertext, 0, NONCE_LENGTH));
        cipher.updateAAD(challenge);
        byte[] pkcs8 = cipher.doFinal(ciphertext, NONCE_LENGTH, ciphertext.length - NONCE_LENGTH);
        try {
            var privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(challenge);
            byte[] signed = signature.sign();

            signature.initVerify(publicKey);
            signature.update(challenge);
            if (!signature.verify(signed)) {
                throw new GeneralSecurityException("引导签名密钥试签验签失败");
            }
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }
}
