package com.iam.admin.bff;

import java.io.IOException;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.token.AccessTokenVerifier;
import com.iam.token.RefreshTokenStore;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
final class BffTokens {
    private static final Set<String> FIELDS = Set.of("access_token", "refresh_token", "id_token", "expires_in",
            "token_type", "tenant_id", "scope");
    private final AdminBffClient client;
    private final BffTransport transport;
    private final ObjectMapper json;
    private final AccessTokenVerifier verifier;
    private final RefreshTokenStore sessions;
    private final JdbcTemplate jdbc;
    private final Clock clock;

    BffTokens(AdminBffClient client, BffTransport transport, ObjectMapper json, AccessTokenVerifier verifier,
              RefreshTokenStore sessions, JdbcTemplate jdbc, Clock clock) {
        this.client = client;
        this.transport = transport;
        this.json = json;
        this.verifier = verifier;
        this.sessions = sessions;
        this.jdbc = jdbc;
        this.clock = clock;
    }

    BffSessions.Session exchange(BffLoginController.Login login, String code) {
        var response = grant(Map.of("grant_type", "authorization_code", "code", code,
                "redirect_uri", login.redirect(), "code_verifier", login.verifier()));
        return validate(response, login.entry(), login.nonce(), null);
    }

    BffSessions.Session refresh(BffSessions.Session previous) {
        var response = grant(Map.of("grant_type", "refresh_token", "refresh_token", previous.refresh()));
        return validate(response, previous.entry(), previous.nonce(), previous);
    }

    private JsonNode grant(Map<String, String> form) {
        String basic = client.clientId() + ":" + client.requireClientSecret();
        String body = form.entrySet().stream().map(e -> e.getKey() + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
        var request = HttpRequest.newBuilder().header("Content-Type", MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .header("Accept", MediaType.APPLICATION_JSON_VALUE)
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(basic.getBytes(StandardCharsets.UTF_8)))
                .POST(HttpRequest.BodyPublishers.ofString(body));
        var response = transport.send("/oauth2/token", request);
        if (response.statusCode() >= 500 || response.statusCode() == 401) throw BffTransport.unavailable();
        try {
            JsonNode result = json.reader().with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY,
                    DeserializationFeature.FAIL_ON_TRAILING_TOKENS).readTree(response.body());
            if (response.statusCode() == 200) return result;
            if (response.statusCode() == 400 && result != null && "invalid_grant".equals(result.path("error").asText())) {
                var code = ErrorCode.valueOf(result.path("code").asText());
                if (code == ErrorCode.AUTH_STATE_UNAVAILABLE) throw BffTransport.unavailable();
                if (code.status().value() == 401 && code != ErrorCode.TOKEN_EXPIRED) throw new BusinessException(code);
            }
            throw invalid();
        } catch (IOException | IllegalArgumentException malformed) {
            throw invalid();
        }
    }

    BffSessions.Session validate(JsonNode body, String entry, String nonce, BffSessions.Session previous) {
        if (body == null || !body.isObject()) throw invalid();
        body.fieldNames().forEachRemaining(name -> {
            if (!FIELDS.contains(name)) throw invalid();
        });
        var lifetime = body.path("expires_in");
        if (!lifetime.isIntegralNumber() || !lifetime.canConvertToLong() || lifetime.longValue() < 1
                || lifetime.longValue() > 9_007_199_254_740_991L || !"Bearer".equals(text(body, "token_type"))) throw invalid();
        if (body.has("scope") && !Set.of("openid " + entry, entry + " openid").contains(text(body, "scope"))) throw invalid();
        String access = text(body, "access_token");
        String refresh = text(body, "refresh_token");
        var claims = verifier.verify(access, "IAM_ADMIN");
        if ("tenant".equals(entry)) {
            if (claims.tenant() == null || !claims.tenant().toString().equals(text(body, "tenant_id"))) throw invalid();
        } else if (!"platform".equals(entry) || claims.tenant() != null || body.has("tenant_id")) {
            throw invalid();
        }
        if (previous == null || body.has("id_token")) {
            verifier.verifyIdToken(text(body, "id_token"), client.clientId(), claims.actor(), nonce, previous != null);
        }
        if (previous != null) {
            var prior = previous.claims();
            if (!prior.sid().equals(claims.sid()) || !prior.actor().equals(claims.actor())
                    || !java.util.Objects.equals(prior.tenant(), claims.tenant()) || prior.version() != claims.version()
                    || prior.tenantVersion() != claims.tenantVersion() || prior.membershipVersion() != claims.membershipVersion()
                    || previous.refresh().equals(refresh)) throw invalid();
        }
        sessions.requireCurrentSession(claims);
        var deadlines = jdbc.query("""
                SELECT expires_at FROM iam_refresh_token WHERE session_id=? AND token_hash=?
                AND consumed_at IS NULL AND revoked_at IS NULL
                """, (row, i) -> row.getTimestamp(1).toInstant(), claims.sid(), SessionDigest.hash(refresh));
        if (deadlines.size() != 1 || !deadlines.getFirst().isAfter(clock.instant())) throw invalid();
        return new BffSessions.Session(entry, claims, access, refresh, deadlines.getFirst(), nonce);
    }

    private static String text(JsonNode body, String key) {
        String value = body.path(key).textValue();
        if (value == null || value.isBlank()) throw invalid();
        return value;
    }

    private static BusinessException invalid() { return new BusinessException(ErrorCode.INVALID_TOKEN); }
}
