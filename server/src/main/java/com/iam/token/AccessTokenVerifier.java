package com.iam.token;

import java.security.GeneralSecurityException;
import java.sql.Timestamp;
import java.text.ParseException;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.SigningKeyVerifier;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class AccessTokenVerifier {
    private final SigningKeyVerifier verifier;
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final String issuer;

    AccessTokenVerifier(JdbcTemplate jdbc, SigningKeyVerifier verifier, Clock clock, @Value("${iam.issuer:}") String issuer) {
        this.jdbc = jdbc;
        this.verifier = verifier;
        this.clock = clock;
        this.issuer = issuer;
    }

    public record Claims(UUID actor, UUID tenant, UUID membership, UUID sid, long version, String audience, String clientId,
                         String clientType, long tenantVersion, long membershipVersion, Long entitlementVersion, Long authzVersion, long expiresAt) {}

    public Claims verify(String compact, String expectedAudience) {
        Claims claims = verifyForAudit(compact);
        if (!claims.audience().equals(expectedAudience)) {
            throw invalid();
        }
        return claims;
    }

    /** 多入口 API 的 Bearer 验签。调用方须再核对实时会话和允许的入口。 */
    public Claims verifyBearer(List<String> headers) {
        if (headers.size() != 1 || !headers.getFirst().regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw invalid();
        }
        return verifyForAudit(headers.getFirst().substring(7));
    }

    /** 管理入口需要记录已验签但越权的业务主体。调用方仍须单独检查受众和实时授权。 */
    public Claims verifyForAudit(String compact) {
        try {
            return validate(verifiedPayload(compact));
        } catch (IllegalArgumentException malformed) {
            throw invalid();
        }
    }

    /** OIDC 的受众是客户端。ID Token 不能替代 API 的访问凭证。 */
    public void verifyIdToken(String compact, String client, UUID account, String nonce, boolean refresh) {
        var claims = verifiedPayload(compact);
        Object audience = claims.get("aud");
        long now = clock.instant().getEpochSecond();
        if (!issuer.equals(claims.get("iss")) || !account.toString().equals(claims.get("sub"))
                || !(client.equals(audience) || List.of(client).equals(audience))
                || claims.containsKey("azp") && !client.equals(claims.get("azp"))
                || number(claims.get("iat")) > now || number(claims.get("exp")) <= now
                || claims.containsKey("nbf") && number(claims.get("nbf")) > now
                || nonce == null || nonce.isBlank()
                || (!refresh || claims.containsKey("nonce")) && !nonce.equals(claims.get("nonce"))) {
            throw invalid();
        }
    }

    private Map<String, Object> verifiedPayload(String compact) {
        if (compact == null || issuer.isBlank()) {
            throw invalid();
        }
        try {
            var token = SignedJWT.parse(compact);
            var header = token.getHeader();
            String kid = header.getKeyID();
            if (!JWSAlgorithm.RS256.equals(header.getAlgorithm()) || kid == null || kid.isBlank() || kid.indexOf(0) >= 0) {
                throw invalid();
            }
            var keys = jdbc.queryForList("""
                    SELECT public_jwk::text FROM iam_jwk_key WHERE kid=? AND
                    (status='ACTIVE' OR (status='VERIFY_ONLY' AND verify_until > ?))
                    """, String.class, kid, Timestamp.from(clock.instant()));
            if (keys.isEmpty() || !token.verify(new RSASSAVerifier(verifier.publicKey(kid, keys.getFirst())))) {
                throw invalid();
            }
            var payload = token.getPayload().toJSONObject();
            if (payload == null) throw invalid();
            return payload;
        } catch (GeneralSecurityException | ParseException | JOSEException | IllegalArgumentException ex) {
            throw invalid();
        }
    }

    Claims validate(Map<String, Object> claims) {
        if (claims == null || !issuer.equals(claims.get("iss"))
                || !(claims.get("jti") instanceof String jti) || jti.isBlank()) {
            throw invalid();
        }
        long now = clock.instant().getEpochSecond();
        long issued = number(claims.get("iat"));
        long expires = number(claims.get("exp"));
        if (issued > now || expires <= issued || expires - issued > KeyRotationService.TOKEN_LIFETIME.toSeconds()
                || claims.containsKey("nbf") && number(claims.get("nbf")) > now) {
            throw invalid();
        }
        UUID actor = uuid(claims.get("sub"));
        UUID sid = uuid(claims.get("sid"));
        long version = version(claims.get("account_token_version"));
        if (!(claims.get("aud") instanceof List<?> audiences) || audiences.size() != 1
                || !(audiences.getFirst() instanceof String audience)
                || !(claims.get("client_id") instanceof String client)
                || !(claims.get("client_type") instanceof String type)) {
            throw invalid();
        }
        boolean management = "IAM_ADMIN".equals(audience);
        if (management) {
            if (!ClientIds.ADMIN_WEB.equals(client) || !"WEB".equals(type)
                    || claims.containsKey("authz_version") || claims.containsKey("entitlement_version") || claims.containsKey("membership_id")) {
                throw invalid();
            }
        } else if (!audience.matches("[A-Z][A-Z0-9_]{0,31}")
                || !client.matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")
                || !("WEB".equals(type) || "WECHAT_MINI".equals(type))) {
            throw invalid();
        }
        UUID tenant = null;
        long tenantVersion = 0;
        long membershipVersion = 0;
        if (!management || claims.containsKey("tenant_id") || claims.containsKey("tenant_version")
                || claims.containsKey("membership_version")) {
            tenant = uuid(claims.get("tenant_id"));
            tenantVersion = version(claims.get("tenant_version"));
            membershipVersion = version(claims.get("membership_version"));
        }
        Long entitlement = management ? null : version(claims.get("entitlement_version"));
        if (now >= expires) {
            throw new BusinessException(ErrorCode.TOKEN_EXPIRED);
        }
        return new Claims(actor, tenant, management ? null : uuid(claims.get("membership_id")), sid, version, audience, client, type,
                tenantVersion, membershipVersion, entitlement, management ? null : version(claims.get("authz_version")), expires);
    }

    private static long version(Object value) {
        long version = number(value);
        if (version == 0) {
            throw invalid();
        }
        return version;
    }

    private static UUID uuid(Object value) {
        if (!(value instanceof String id) || !UUID.fromString(id).toString().equals(id)) {
            throw invalid();
        }
        return UUID.fromString(id);
    }

    private static long number(Object value) {
        if (!(value instanceof Long || value instanceof Integer)) {
            throw invalid();
        }
        long number = ((Number) value).longValue();
        if (number < 0 || number > 9_007_199_254_740_991L) {
            throw invalid();
        }
        return number;
    }

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_TOKEN);
    }
}
