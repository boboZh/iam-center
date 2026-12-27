package com.iam.auth;

import java.time.temporal.ChronoUnit;
import java.util.UUID;

import com.iam.token.RefreshTokenStore;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

record BusinessTokens(String access_token, String refresh_token, long expires_in, String token_type,
                      UUID tenant_id, boolean tenant_fallback, UUID membership_id, long membership_version) {
    static ResponseEntity<BusinessTokens> response(RefreshTokenStore.Tokens issued, boolean fallback) {
        var jwt = issued.accessToken();
        var result = new BusinessTokens(jwt.getTokenValue(), issued.refreshToken().getTokenValue(),
                ChronoUnit.SECONDS.between(jwt.getIssuedAt(), jwt.getExpiresAt()), "Bearer",
                UUID.fromString(jwt.getClaimAsString("tenant_id")), fallback,
                UUID.fromString(jwt.getClaimAsString("membership_id")), jwt.getClaim("membership_version"));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON).body(result);
    }

    @Override public String toString() { return "BusinessTokens[REDACTED]"; }
}
