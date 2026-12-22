package com.iam.infrastructure;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.ParseException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.springframework.stereotype.Component;

/** 激活前从待入库的公钥 JSON 和私钥密文恢复密钥对，验证 RS256 签名。 */
@Component
public class SigningKeyVerifier {
    private static final Set<String> PRIVATE_FIELDS = Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k");
    private static final int NONCE_LENGTH = 12;
    public static final String KEK_REF = "IAM_JWK_KEK";

    public record EncryptedKey(String kid, String publicJwk, byte[] ciphertext) {}

    public EncryptedKey generate(byte[] kek) throws GeneralSecurityException, JOSEException, ParseException {
        String kid = UUID.randomUUID().toString();
        var key = new RSAKeyGenerator(3072).keyID(kid).keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256).generate();
        byte[] nonce = new byte[NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(kid.getBytes(StandardCharsets.UTF_8));
        byte[] pkcs8 = key.toPrivateKey().getEncoded();
        byte[] encrypted;
        try {
            encrypted = cipher.doFinal(pkcs8);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }

        byte[] ciphertext = ByteBuffer.allocate(nonce.length + encrypted.length)
                .put(nonce).put(encrypted).array();
        String publicJwk = key.toPublicJWK().toJSONString();
        verify(kid, publicJwk, ciphertext, kek);
        return new EncryptedKey(kid, publicJwk, ciphertext);
    }

    void verify(String kid, String publicJwk, byte[] ciphertext, byte[] kek)
            throws GeneralSecurityException, JOSEException, ParseException {
        restore(kid, publicJwk, ciphertext, kek);
    }

    // 只按白名单重建公钥，避免透传数据库内的扩展字段或由库宽松解码非法 n/e。
    public RSAKey publicKey(String kid, String publicJwk)
            throws GeneralSecurityException, JOSEException, ParseException {
        var fields = JSONObjectUtils.parse(publicJwk);
        if (kid == null || kid.isBlank() || !kid.equals(fields.get("kid"))
                || !"RSA".equals(fields.get("kty")) || PRIVATE_FIELDS.stream().anyMatch(fields::containsKey)) {
            throw new GeneralSecurityException("引导公钥标识不匹配或包含私钥");
        }
        var key = new RSAKey.Builder(unsigned(fields.get("n")), unsigned(fields.get("e")))
                .keyID(kid).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).build();
        key.toRSAPublicKey();
        return key;
    }

    private Base64URL unsigned(Object field) throws GeneralSecurityException {
        if (field instanceof String value && value.matches("[A-Za-z0-9_-]+") && value.length() % 4 != 1) {
            byte[] bytes = Base64.getUrlDecoder().decode(value);
            if (bytes[0] != 0 && Base64URL.encode(bytes).toString().equals(value)) {
                return new Base64URL(value);
            }
        }
        throw new GeneralSecurityException("RSA 公钥参数无效");
    }

    public RSAKey restore(String kid, String publicJwk, byte[] ciphertext, byte[] kek)
            throws GeneralSecurityException, JOSEException, ParseException {
        RSAKey jwk = publicKey(kid, publicJwk);
        if (ciphertext == null || ciphertext.length <= NONCE_LENGTH + 16) {
            throw new GeneralSecurityException("签名密钥密文无效");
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
            return new RSAKey.Builder(jwk).privateKey((RSAPrivateKey) privateKey).build();
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }
}
