package com.iam.token;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.sql.Timestamp;
import java.text.ParseException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import com.iam.common.BusinessException;
import com.iam.common.CredentialProperties;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.SigningKeyVerifier;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
final class JwkKeyStore implements JWKSource<SecurityContext> {
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final ConfigurableEnvironment environment;
    private final SigningKeyVerifier verifier;
    private volatile Cache cached;

    private record Stored(String kid, String json, String reference, ByteBuffer ciphertext) {}
    private record Cache(List<Stored> rows, Snapshot snapshot) {}

    JwkKeyStore(JdbcTemplate jdbc, Clock clock, ConfigurableEnvironment environment, SigningKeyVerifier verifier) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.environment = environment;
        this.verifier = verifier;
    }

    record Snapshot(RSAKey active, List<RSAKey> publicKeys) {
        @Override
        public String toString() {
            return "JWK snapshot (" + publicKeys.size() + " keys)";
        }
    }

    // SAS 的公开密钥源和默认验签器只能拿到公钥。
    @Override
    public List<JWK> get(JWKSelector selector, SecurityContext context) {
        return selector.select(new JWKSet(new ArrayList<>(current().publicKeys())));
    }

    @Scheduled(initialDelayString = "${iam.jwk.refresh-delay:PT30S}", fixedDelayString = "${iam.jwk.refresh-delay:PT30S}")
    void refresh() {
        Timestamp now = Timestamp.from(clock.instant());
        jdbc.update("""
                UPDATE iam_jwk_key SET status='RETIRED', retired_at=?
                WHERE status='VERIFY_ONLY' AND verify_until<=?
                """, now, now);
        read(null);
    }

    // 取用时核对完整有效集合，避免另一实例完成切换后继续使用旧快照。
    Snapshot current() {
        return read(cached);
    }

    // 事务内校验必须绕过缓存，提交前不发布新私钥。
    Snapshot loadUncached() {
        return decode(rows());
    }

    SigningKeyVerifier.EncryptedKey generate() {
        try {
            byte[] kek = kek();
            try {
                return verifier.generate(kek);
            } finally {
                Arrays.fill(kek, (byte) 0);
            }
        } catch (GeneralSecurityException | ParseException | JOSEException | IllegalArgumentException
                 | IllegalStateException invalid) {
            throw unavailable();
        }
    }

    private byte[] kek() {
        return Base64.getUrlDecoder().decode(CredentialProperties.randomValue(environment, SigningKeyVerifier.KEK_REF));
    }

    private Snapshot read(Cache previous) {
        List<Stored> rows = rows();
        if (previous != null && previous.rows().equals(rows)) {
            return previous.snapshot();
        }
        Snapshot next = decode(rows);
        cached = new Cache(rows, next);
        return next;
    }

    private List<Stored> rows() {
        return jdbc.query("""
                SELECT kid, public_jwk::text, kek_ref,
                       CASE WHEN status='ACTIVE' THEN private_key_ciphertext END AS ciphertext
                FROM iam_jwk_key WHERE status='ACTIVE' OR (status='VERIFY_ONLY' AND verify_until>?)
                ORDER BY status, kid
                """, (row, i) -> {
            byte[] encrypted = row.getBytes("ciphertext");
            return new Stored(row.getString("kid"), row.getString("public_jwk"), row.getString("kek_ref"),
                    encrypted == null ? null : ByteBuffer.wrap(encrypted));
        }, Timestamp.from(clock.instant()));
    }

    private Snapshot decode(List<Stored> rows) {
        RSAKey active = null;
        List<RSAKey> published = new ArrayList<>();
        try {
            for (Stored row : rows) {
                if (row.ciphertext() == null) {
                    published.add(verifier.publicKey(row.kid(), row.json()));
                    continue;
                }
                if (active != null || !SigningKeyVerifier.KEK_REF.equals(row.reference())) {
                    throw unavailable();
                }
                byte[] kek = kek();
                try {
                    active = verifier.restore(row.kid(), row.json(), row.ciphertext().array(), kek);
                    published.add(active.toPublicJWK());
                } finally {
                    Arrays.fill(kek, (byte) 0);
                }
            }
        } catch (GeneralSecurityException | ParseException | JOSEException | IllegalArgumentException
                 | IllegalStateException invalid) {
            throw unavailable();
        }
        if (active == null) {
            throw unavailable();
        }
        return new Snapshot(active, List.copyOf(published));
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
