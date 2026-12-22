package com.iam.token;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService;
import com.iam.identity.AccountAccessService.Operator;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.infrastructure.SigningKeyVerifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
public class KeyRotationService {
    static final Duration TOKEN_LIFETIME = Duration.ofMinutes(30);
    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final JwkKeyStore keys;
    private final AccountAccessService access;
    private final Clock clock;

    KeyRotationService(JdbcTemplate jdbc, TransactionTemplate transaction, JwkKeyStore keys,
                       AccountAccessService access, Clock clock) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.keys = keys;
        this.access = access;
        this.clock = clock;
    }

    public record Activation(String kid, Instant activatedAt) {}

    public Activation rotate(Operator operator) {
        AuthStateTransactions.requireOutsideTransaction();
        // 生成和试签不占用写锁。两个请求基于同一把旧钥时，只允许一次切换。
        var oldPublicKey = keys.loadUncached().active().toPublicJWK();
        String previous = oldPublicKey.getKeyID();
        var next = keys.generate();
        return transaction.execute(tx -> {
            access.lockPlatformSession(operator);
            if (jdbc.queryForList("""
                    SELECT kid FROM iam_jwk_key WHERE kid=? AND status='ACTIVE' FOR UPDATE
                    """, String.class, previous).isEmpty()) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            Instant activated = clock.instant().truncatedTo(ChronoUnit.MICROS);
            Timestamp until = Timestamp.from(activated.plus(TOKEN_LIFETIME));
            int changed = jdbc.update("""
                    UPDATE iam_jwk_key SET status='VERIFY_ONLY', verify_until=? WHERE kid=? AND status='ACTIVE'
                    """, until, previous);
            if (changed != 1) {
                throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
            }
            jdbc.update("""
                    INSERT INTO iam_jwk_key(kid,status,public_jwk,private_key_ciphertext,kek_ref,activated_at)
                    VALUES (?,'ACTIVE',?::jsonb,?,?,?)
                    """, next.kid(), next.publicJwk(), next.ciphertext(), SigningKeyVerifier.KEK_REF,
                    Timestamp.from(activated));
            // 读取实际落库数据再试签。校验异常回滚整个切换，保留旧 ACTIVE。
            var saved = keys.loadUncached();
            boolean windowSaved = jdbc.queryForObject("""
                    SELECT EXISTS (SELECT FROM iam_jwk_key WHERE kid=? AND status='VERIFY_ONLY' AND verify_until=?)
                       AND EXISTS (SELECT FROM iam_jwk_key WHERE kid=? AND status='ACTIVE'
                                   AND activated_at=? AND verify_until IS NULL)
                    """, Boolean.class, previous, until, next.kid(), Timestamp.from(activated));
            if (!windowSaved || !next.kid().equals(saved.active().getKeyID())
                    || !saved.publicKeys().contains(oldPublicKey)) {
                throw new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
            }
            return new Activation(next.kid(), activated);
        });
    }
}
