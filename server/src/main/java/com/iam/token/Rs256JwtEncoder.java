package com.iam.token;

import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
class Rs256JwtEncoder implements JwtEncoder {
    private final JwkKeyStore keys;
    private final JdbcTemplate jdbc;
    private final AccessTokenVerifier verifier;
    private final Clock clock;
    private final String issuer;

    Rs256JwtEncoder(JwkKeyStore keys, JdbcTemplate jdbc, AccessTokenVerifier verifier, Clock clock,
                    @Value("${iam.issuer:}") String issuer) {
        this.keys = keys;
        this.jdbc = jdbc;
        this.verifier = verifier;
        this.clock = clock;
        this.issuer = issuer;
    }

    @Override
    @Transactional
    public Jwt encode(JwtEncoderParameters parameters) {
        var header = parameters.getJwsHeader();
        var claims = parameters.getClaims();
        if (header == null || !SignatureAlgorithm.RS256.equals(header.getAlgorithm())
                || issuer.isBlank() || !issuer.equals(String.valueOf(claims.getClaims().get("iss")))) {
            throw invalid();
        }
        // 与轮换的 FOR UPDATE 互斥。若等待期间旧行降级，下一条语句重新获取已提交的新 ACTIVE。
        String sql = "SELECT kid FROM iam_jwk_key WHERE status='ACTIVE' FOR SHARE";
        var locked = jdbc.queryForList(sql, String.class);
        if (locked.isEmpty()) {
            locked = jdbc.queryForList(sql, String.class);
        }
        var active = keys.current().active();
        if (!locked.equals(List.of(active.getKeyID()))
                || header.getKeyId() != null && !active.getKeyID().equals(header.getKeyId())) {
            throw invalid();
        }

        // JWTClaimsSet 会把单元素 aud 转为标量。直接签署 JSON，保留数组和整数类型。
        Map<String, Object> payload = new LinkedHashMap<>(claims.getClaims());
        payload.put("iss", issuer);
        payload.replaceAll((name, value) -> {
            if (value instanceof Instant instant) {
                return instant.getEpochSecond();
            }
            if (value instanceof Date date) {
                return date.toInstant().getEpochSecond();
            }
            return value;
        });
        if (payload.containsKey("azp")) {
            if (!(payload.get("azp") instanceof String client) || !List.of(client).equals(payload.get("aud"))
                    || claims.getExpiresAt() == null || !claims.getExpiresAt().isAfter(clock.instant())
                    || payload.containsKey("account_token_version")) {
                throw invalid();
            }
        } else {
            try {
                verifier.validate(payload);
            } catch (BusinessException rejected) {
                if (rejected.code() == ErrorCode.TOKEN_EXPIRED) {
                    throw new ExpiredAccessToken();
                }
                throw invalid();
            } catch (IllegalArgumentException malformed) {
                throw invalid();
            }
        }

        var jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(active.getKeyID()).build(),
                new Payload(payload));
        try {
            jws.sign(new RSASSASigner(active));
        } catch (JOSEException failure) {
            throw new JwtEncodingException("RS256 签名失败");
        }
        return new Jwt(jws.serialize(), claims.getIssuedAt(), claims.getExpiresAt(),
                jws.getHeader().toJSONObject(), claims.getClaims());
    }

    // 等待签名密钥期间 AT 可能到期，刷新事务需要复核具体期限。其他编码错误照常上报。
    static final class ExpiredAccessToken extends JwtEncodingException {
        ExpiredAccessToken() {
            super("JWT 签发参数无效");
        }
    }

    private static JwtEncodingException invalid() {
        return new JwtEncodingException("JWT 签发参数无效");
    }
}
