package com.iam.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;

import com.iam.common.BusinessException;
import com.iam.infrastructure.SigningKeyVerifier;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Transactional
class JwkKeyStoreIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired Clock clock;
    @Autowired SigningKeyVerifier verifier;
    @Autowired ConfigurableEnvironment environment;

    @Test
    void refreshesBootstrapKeyAndOnlyReadsPublicPartsOfUnexpiredOldKeys() throws Exception {
        var time = new AdjustableClock(clock.instant());
        var store = new JwkKeyStore(jdbc, time, environment, verifier);
        store.refresh();
        var first = store.current();
        assertThat(first.active().isPrivate()).isTrue();
        assertThat(first.publicKeys()).containsExactly(first.active().toPublicJWK());
        assertThat(store.current()).isSameAs(first);
        String old = new RSAKeyGenerator(2048).keyID("old").generate().toPublicJWK().toJSONString();
        jdbc.update("""
                INSERT INTO iam_jwk_key(kid,status,public_jwk,kek_ref,private_key_ciphertext,activated_at,verify_until)
                VALUES ('old','VERIFY_ONLY',?::jsonb,'unavailable',?::bytea,now(),?)
                """, old, new byte[1], Timestamp.from(time.instant().plusSeconds(10)));
        var keys = store.current().publicKeys();
        assertThat(keys).extracting(RSAKey::getKeyID).containsExactly(first.active().getKeyID(), "old");
        assertThat(keys).noneMatch(RSAKey::isPrivate);
        time.advance(Duration.ofSeconds(10));
        assertThat(store.current().publicKeys()).isEqualTo(first.publicKeys());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_jwk_key", Integer.class)).isEqualTo(2);
    }

    @ParameterizedTest
    @ValueSource(strings = {"kek_ref='OTHER'", "private_key_ciphertext='x'::bytea",
            "public_jwk=public_jwk || '{\"n\":\"A\"}'::jsonb",
            "status='VERIFY_ONLY', verify_until=now()+interval '1 hour'"})
    void neverUsesACachedKeyAfterInvalidChange(String change) {
        var store = new JwkKeyStore(jdbc, clock, environment, verifier);
        store.refresh();
        jdbc.update("UPDATE iam_jwk_key SET " + change);
        assertThatThrownBy(store::refresh).isInstanceOf(BusinessException.class);
        assertThatThrownBy(store::current).hasMessage("AUTH_STATE_UNAVAILABLE");
    }

    @Test
    void missingOrWrongKekCannotLoadPrivateKey() {
        var env = new MockEnvironment();
        var store = new JwkKeyStore(jdbc, clock, env, verifier);
        assertThatThrownBy(store::current).hasMessage("AUTH_STATE_UNAVAILABLE");
        env.setProperty("IAM_JWK_KEK", IAM_ADMIN_BFF_CLIENT_SECRET);
        assertThatThrownBy(store::current).hasMessage("AUTH_STATE_UNAVAILABLE");
    }
}
