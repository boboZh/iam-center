package com.iam.token;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.RefreshSessionArchive;
import com.iam.token.RefreshTokenStore.Tokens;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@TestPropertySource(properties = "iam.issuer=https://iam.test")
class RefreshTokenIT extends SessionFixture {
    @ParameterizedTest
    @ValueSource(strings = {"platform", "tenant", "WEB", "WECHAT_MINI"})
    void persistsOnlyDigestAndApplicableSnapshot(String kind) {
        var now = clock.instant();
        Tokens result = create(kind);
        var raw = result.refreshToken().getTokenValue();
        assertThat(Base64.getUrlDecoder().decode(raw)).hasSize(32);
        assertThat(result.toString()).doesNotContain(raw);
        assertThat(jdbc.queryForObject("""
                SELECT token_hash FROM iam_refresh_token WHERE session_id=? AND consumed_at IS NULL AND revoked_at IS NULL
                  AND issued_at=? AND expires_at=?
                """, String.class, sid, Timestamp.from(now), Timestamp.from(now.plus(Duration.ofDays(7)))))
                .isEqualTo(SessionDigest.hash(raw)).matches("[0-9a-f]{64}");
        var context = input(kind, sid);
        var claims = verifier.verify(result.accessToken().getTokenValue(), context.audience());
        assertThat(claims.sid()).isEqualTo(sid);
        assertThat(claims.actor()).isEqualTo(context.account());
        assertThat(claims.tenant()).isEqualTo(context.tenant());
        var row = jdbc.queryForMap("SELECT * FROM iam_refresh_session WHERE session_id=?", sid);
        assertThat(row).containsEntry("account_token_version", 2L)
                .containsEntry("tenant_version", context.tenant() == null ? null : 3L)
                .containsEntry("membership_version", context.tenant() == null ? null : 4L)
                .containsEntry("entitlement_version", context.client() == admin ? null : 5L)
                .containsEntry("device_info", "MOBILE")
                .containsEntry("absolute_expires_at", Timestamp.from(now.plus(Duration.ofDays(30))))
                .containsEntry("idle_expires_at", Timestamp.from(now.plus(Duration.ofDays(7))));
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("ACTIVE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_outbox WHERE state_key=?",
                Integer.class, "iam:session:state:" + sid)).isZero();
    }

    @ParameterizedTest
    @ValueSource(strings = {"platform", "tenant"})
    void personalWithHistoricalRoleCannotRefreshOrIssueManagementTokens(String kind) {
        var session = input(kind, sid);
        var issued = create(kind);
        jdbc.update("UPDATE iam_refresh_session SET account_id=? WHERE session_id=?", account, sid);
        String raw = issued.refreshToken().getTokenValue();
        assertThatThrownBy(() -> rotateWeb(admin, raw)).isInstanceOf(OAuth2AuthenticationException.class);
        assertThat(jdbc.queryForObject("SELECT consumed_at IS NULL FROM iam_refresh_token WHERE session_id=?",
                Boolean.class, sid)).isTrue();
        var legacy = new RefreshTokenStore.NewSession(UUID.randomUUID(), account, 2, session.tenant(),
                "IAM_ADMIN", admin, "WEB", Set.of("openid", kind), "test");
        assertThatThrownBy(() -> store.create(legacy, jwt -> {})).isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void configuredIdleCannotExceedAbsolute() {
        var limited = new RefreshTokenStore(jdbc, transactions, outbox, access, clock, audit, authority, accounts,
                Duration.ofDays(2), Duration.ofMinutes(10));
        var tokens = limited.create(input("WEB", sid), jwt -> {});
        assertThat(tokens.accessToken().getExpiresAt()).isEqualTo(clock.instant().plusSeconds(600));
        assertThat(tokens.refreshToken().getExpiresAt()).isEqualTo(tokens.accessToken().getExpiresAt());
    }

    @Test
    void shorterIdleConfigurationCannotRollBackPublishedDeadline() {
        var first = create("WECHAT_MINI").refreshToken();
        var key = "iam:session:state:" + sid;
        var published = redis.opsForValue().get(key);
        assertThat(published).isNotNull().isEqualTo(AuthStateService.sessionSnapshot(jdbc, sid));

        clock.advance(Duration.ofMinutes(1));
        var shorter = new RefreshTokenStore(jdbc, transactions, outbox, access, clock, audit, authority, accounts,
                Duration.ofMinutes(2), Duration.ofDays(30));
        var next = shorter.refreshMini(first.getTokenValue(), mini).refreshToken();
        assertThat(next.getExpiresAt()).isEqualTo(first.getExpiresAt());
        assertThat(jdbc.queryForObject("""
                SELECT s.idle_expires_at FROM iam_refresh_session s JOIN iam_refresh_token r USING(session_id)
                WHERE s.session_id=? AND r.token_hash=? AND r.consumed_at IS NULL AND r.revoked_at IS NULL
                  AND r.expires_at=s.idle_expires_at AND s.last_refresh_at=?
                """, Timestamp.class, sid, SessionDigest.hash(next.getTokenValue()), Timestamp.from(clock.instant()))
                .toInstant()).isEqualTo(first.getExpiresAt());
        assertThat(redis.opsForValue().get(key)).isEqualTo(published);
        assertThat(jdbc.queryForList("SELECT state_key FROM iam_auth_state_outbox WHERE state_key=?", key)).isEmpty();
    }

    @Test
    void guardStaleAccountOrFailedPersistenceLeaveNoSession() {
        assertThatThrownBy(() -> store.create(input("WEB", sid), jwt -> { throw new IllegalStateException(); }))
                .isInstanceOf(IllegalStateException.class);
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())",
                "iam:membership:" + account + ":" + tenant);
        assertThatThrownBy(() -> create("WEB")).isInstanceOf(OAuth2AuthenticationException.class);
        jdbc.update("UPDATE iam_account SET account_token_version=3 WHERE account_id=?", account);
        assertThatThrownBy(() -> create("WEB")).isInstanceOf(OAuth2AuthenticationException.class);
        assertThat(jdbc.queryForList("SELECT * FROM iam_refresh_session WHERE session_id=?", sid)).isEmpty();
        assertThat(jdbc.queryForList("SELECT * FROM iam_refresh_token WHERE session_id=?", sid)).isEmpty();
        assertThat(redis.hasKey("iam:session:state:" + sid)).isFalse();
    }

    @Autowired SessionAuthority authority;
    @Autowired AccountAccessService accounts;
    @Autowired RefreshTokenRotationAuthenticationProvider provider;
    @Autowired RefreshSessionArchive archive;
    @Autowired JwtEncoder encoder;
    @Autowired AccessTokenCustomizer customizer;

    private OAuth2AccessTokenAuthenticationToken rotateWeb(RegisteredClient client, String raw) {
        var principal = new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                "authenticated");
        var request = new OAuth2RefreshTokenAuthenticationToken(raw, principal, Set.of(), Map.of());
        return (OAuth2AccessTokenAuthenticationToken) provider.authenticate(request);
    }

    @ParameterizedTest
    @CsvSource({
            "method, invalid_client, INVALID_CREDENTIALS",
            "grant, unauthorized_client, ACCESS_DENIED",
            "scope, invalid_request, INVALID_REQUEST",
            "extra, invalid_request, INVALID_REQUEST",
            "unknown, invalid_grant, INVALID_TOKEN"
    })
    void webRejectionWritesOneAnonymousAudit(String scenario, String oauthError, String reason) {
        var principal = new OAuth2ClientAuthenticationToken(scenario.equals("grant") ? mini : web,
                scenario.equals("method") ? ClientAuthenticationMethod.NONE : ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
                "authenticated");
        var request = new OAuth2RefreshTokenAuthenticationToken("private-refresh-token", principal,
                scenario.equals("scope") ? Set.of("openid") : Set.of(),
                scenario.equals("extra") ? Map.of("extra", "private-value") : Map.of());
        var http = new MockHttpServletRequest();
        var previous = RequestContextHolder.getRequestAttributes();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(http));
        try {
            assertThatThrownBy(() -> provider.authenticate(request))
                    .isInstanceOfSatisfying(OAuth2AuthenticationException.class, failure -> {
                        assertThat(failure.getError().getErrorCode()).isEqualTo(oauthError);
                        assertThat(failure.getError().getDescription()).isEqualTo(reason);
                    });
        } finally {
            RequestContextHolder.setRequestAttributes(previous);
        }
        var row = jdbc.queryForMap("SELECT * FROM iam_audit_log WHERE request_id=?",
                GlobalExceptionHandler.requestId(http).toString());
        assertThat(row).containsEntry("action", "REFRESH").containsEntry("target", "iam_refresh_token")
                .containsEntry("actor_id", null).containsEntry("tenant_id", null)
                .containsEntry("result", "FAILURE").containsEntry("summary", reason);
        assertThat(row.toString()).doesNotContain("private-refresh-token", "private-value");
    }

    @ParameterizedTest
    @ValueSource(strings = {"WEB", "platform", "tenant"})
    void webRetainsOriginalContextAndReportsReplayAfterCommit(String kind) {
        var raw = create(kind).refreshToken().getTokenValue();
        var client = input(kind, sid).client();
        var result = rotateWeb(client, raw);
        assertThat(result.getRefreshToken().getTokenValue()).isNotEqualTo(raw);
        assertThat(result.getAdditionalParameters()).isEqualTo(switch (kind) {
            case "WEB" -> Map.of("tenant_id", tenant.toString(), "tenant_fallback", false);
            case "tenant" -> Map.of("tenant_id", tenant.toString());
            default -> Map.of();
        });
        assertThatThrownBy(() -> rotateWeb(client, raw)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                failure -> {
                    assertThat(failure.getError().getErrorCode()).isEqualTo("invalid_grant");
                    assertThat(failure.getError().getDescription()).isEqualTo("REFRESH_REPLAY_DETECTED");
                });
        assertRevoked();
        assertThatThrownBy(() -> rotateWeb(client, result.getRefreshToken().getTokenValue()))
                .isInstanceOf(OAuth2AuthenticationException.class);
    }

    private void assertRevoked() {
        assertThat(jdbc.queryForObject("SELECT status FROM iam_refresh_session WHERE session_id=?", String.class, sid))
                .isEqualTo("REVOKED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_refresh_token WHERE session_id=? AND revoked_at IS NULL",
                Integer.class, sid)).isZero();
        assertThat(redis.opsForValue().get("iam:session:state:" + sid)).contains("REVOKED");
        assertThat(jdbc.queryForList("SELECT summary FROM iam_audit_log WHERE target=? AND result='FAILURE'",
                String.class, sid.toString())).contains("REFRESH_REPLAY_DETECTED");
    }

    @Test
    void expiredConsumedHashSurvivesArchiveAndCannotRevokeDifferentClient() {
        var first = create("WECHAT_MINI").refreshToken().getTokenValue();
        clock.advance(Duration.ofDays(6));
        var second = store.refreshMini(first, mini).refreshToken();
        clock.advance(Duration.ofDays(2));
        // 归档按 PostgreSQL 的 now() 判断过期，测试时钟只影响应用端。
        jdbc.update("""
                UPDATE iam_refresh_token SET issued_at=now()-interval '8 days',
                    consumed_at=now()-interval '2 days', expires_at=now()-interval '1 day'
                WHERE session_id=? AND token_hash=? AND consumed_at IS NOT NULL
                """, sid, SessionDigest.hash(first));
        assertThat(jdbc.queryForObject("""
                SELECT r.expires_at <= now() AND r.consumed_at IS NOT NULL AND s.status='ACTIVE'
                    AND s.idle_expires_at > now() AND s.absolute_expires_at > now()
                FROM iam_refresh_token r JOIN iam_refresh_session s USING(session_id)
                WHERE s.session_id=? AND r.token_hash=?
                """, Boolean.class, sid, SessionDigest.hash(first))).isTrue();
        archive.archiveExpired();
        assertThatThrownBy(() -> rotateWeb(web, first)).isInstanceOf(OAuth2AuthenticationException.class);
        store.refreshMini(second.getTokenValue(), mini);
        assertThatThrownBy(() -> store.refreshMini(first, mini)).hasMessage("REFRESH_REPLAY_DETECTED");
        assertRevoked();
    }

    @Test
    void idleAndAbsoluteDeadlinesAreExclusive() {
        var raw = create("WECHAT_MINI").refreshToken().getTokenValue();
        clock.advance(Duration.ofDays(7));
        assertThatThrownBy(() -> store.refreshMini(raw, mini)).hasMessage("SESSION_REVOKED");
        var next = store.create(input("WECHAT_MINI", UUID.randomUUID()), jwt -> {}).refreshToken();
        var absolute = clock.instant().plus(Duration.ofDays(30));
        for (int i = 0; i < 5; i++) {
            clock.advance(Duration.ofDays(5));
            next = store.refreshMini(next.getTokenValue(), mini).refreshToken();
        }
        assertThat(next.getExpiresAt()).isEqualTo(absolute);
        clock.advance(Duration.ofDays(5));
        String last = next.getTokenValue();
        assertThatThrownBy(() -> store.refreshMini(last, mini)).hasMessage("SESSION_REVOKED");
    }

    private Instant expireSubscriptionInOneMinute() {
        var end = clock.instant().plusSeconds(60);
        jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?", Timestamp.from(end), tenant);
        return end;
    }

    @ParameterizedTest
    @ValueSource(strings = {"WEB", "WECHAT_MINI"})
    void refreshJustBeforeSubscriptionExpiryClipsAccessTokenOnly(String kind) {
        var end = expireSubscriptionInOneMinute();
        var raw = create(kind).refreshToken().getTokenValue();
        clock.advance(Duration.ofSeconds(59));

        if ("WEB".equals(kind)) {
            var result = rotateWeb(web, raw);
            assertThat(result.getAccessToken().getExpiresAt()).isEqualTo(end);
            assertThat(result.getRefreshToken().getExpiresAt()).isAfter(end);
        } else {
            var result = store.refreshMini(raw, mini);
            assertThat(result.accessToken().getExpiresAt()).isEqualTo(end);
            assertThat(result.refreshToken().getExpiresAt()).isAfter(end);
        }
    }

    @ParameterizedTest
    @CsvSource({"WEB,60", "WEB,61", "WECHAT_MINI,60", "WECHAT_MINI,61"})
    void naturalSubscriptionExpiryPreservesReasonAndSession(String kind, long elapsedSeconds) {
        var end = expireSubscriptionInOneMinute();
        var initial = create(kind);
        assertThat(initial.accessToken().getExpiresAt()).isEqualTo(end);
        clock.advance(Duration.ofSeconds(elapsedSeconds));
        assertThat(initial.refreshToken().getExpiresAt()).isAfter(clock.instant());

        var raw = initial.refreshToken().getTokenValue();
        if ("WEB".equals(kind)) {
            assertThatThrownBy(() -> rotateWeb(web, raw))
                    .isInstanceOfSatisfying(OAuth2AuthenticationException.class, failure -> {
                        assertThat(failure.getError().getErrorCode()).isEqualTo("invalid_grant");
                        assertThat(failure.getError().getDescription()).isEqualTo("PRODUCT_NOT_SUBSCRIBED");
                    });
        } else {
            assertThatThrownBy(() -> store.refreshMini(raw, mini))
                    .isInstanceOfSatisfying(BusinessException.class, failure ->
                            assertThat(failure.code()).isEqualTo(ErrorCode.PRODUCT_NOT_SUBSCRIBED));
        }
        assertSubscriptionRejection(initial);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void subscriptionExpiringDuringSigningCannotConsumeRefreshToken(boolean beforeEncoding) {
        expireSubscriptionInOneMinute();
        var initial = create("WECHAT_MINI");
        var slowSigning = new SessionAccessTokens(parameters -> {
            if (beforeEncoding) {
                clock.advance(Duration.ofSeconds(1));
            }
            var jwt = encoder.encode(parameters);
            if (!beforeEncoding) {
                clock.advance(Duration.ofSeconds(1));
            }
            return jwt;
        }, customizer, "https://iam.test");
        var rotating = new RefreshTokenStore(jdbc, transactions, outbox, slowSigning, clock, audit, authority,
                accounts, Duration.ofDays(7), Duration.ofDays(30));
        clock.advance(Duration.ofSeconds(59));

        assertThatThrownBy(() -> rotating.refreshMini(initial.refreshToken().getTokenValue(), mini))
                .isInstanceOfSatisfying(BusinessException.class, failure ->
                        assertThat(failure.code()).isEqualTo(ErrorCode.PRODUCT_NOT_SUBSCRIBED));
        assertSubscriptionRejection(initial);
    }

    @Test
    void expiredSubscriptionDoesNotMaskSessionExpiryOrReplay() {
        expireSubscriptionInOneMinute();
        var first = create("WECHAT_MINI").refreshToken().getTokenValue();
        var next = store.refreshMini(first, mini).refreshToken().getTokenValue();
        clock.advance(Duration.ofDays(7));

        assertThatThrownBy(() -> store.refreshMini(next, mini)).hasMessage("SESSION_REVOKED");
        assertThatThrownBy(() -> store.refreshMini(first, mini)).hasMessage("REFRESH_REPLAY_DETECTED");
        assertRevoked();
    }

    private void assertSubscriptionRejection(Tokens initial) {
        var auditRow = jdbc.queryForMap("""
                SELECT actor_id,tenant_id,result,summary FROM iam_audit_log WHERE target=? AND action='REFRESH'
                """, sid.toString());
        assertThat(auditRow).containsEntry("actor_id", account).containsEntry("tenant_id", tenant)
                .containsEntry("result", "FAILURE").containsEntry("summary", "PRODUCT_NOT_SUBSCRIBED");
        var row = jdbc.queryForMap("""
                SELECT s.status,s.last_refresh_at,s.idle_expires_at,r.token_hash,r.consumed_at,r.revoked_at
                FROM iam_refresh_session s JOIN iam_refresh_token r USING(session_id) WHERE s.session_id=?
                """, sid);
        assertThat(row).containsEntry("status", "ACTIVE").containsEntry("last_refresh_at", null)
                .containsEntry("idle_expires_at", Timestamp.from(initial.refreshToken().getExpiresAt()))
                .containsEntry("token_hash", SessionDigest.hash(initial.refreshToken().getTokenValue()))
                .containsEntry("consumed_at", null).containsEntry("revoked_at", null);
    }

    @ParameterizedTest
    @ValueSource(strings = {"account", "tenant", "membership", "subscription", "guard", "product", "secret", "expiry", "role"})
    void staleAuthorityCannotConsumeOrExtend(String change) {
        String kind = change.equals("role") ? "tenant" : "WEB";
        var before = create(kind).refreshToken();
        clock.advance(Duration.ofDays(1));
        switch (change) {
            case "account" -> jdbc.update("UPDATE iam_account SET account_token_version=3 WHERE account_id=?", account);
            case "tenant" -> jdbc.update("UPDATE iam_tenant SET tenant_version=4 WHERE tenant_id=?", tenant);
            case "membership" -> jdbc.update("UPDATE iam_account_tenant SET membership_version=6 WHERE tenant_id=?", tenant);
            case "subscription" -> jdbc.update("UPDATE iam_tenant_subscription SET entitlement_version=6 WHERE tenant_id=?", tenant);
            case "guard" -> jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())",
                    "iam:entitlement:" + tenant + ":FORM");
            case "product" -> jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE product_code='FORM'");
            case "secret" -> jdbc.update("UPDATE oauth2_registered_client SET client_secret='rotated' WHERE id=?", web.getId());
            case "expiry" -> jdbc.update("UPDATE iam_tenant_subscription SET expires_at=? WHERE tenant_id=?",
                    Timestamp.from(clock.instant()), tenant);
            case "role" -> jdbc.update("UPDATE iam_account_tenant SET iam_role='MEMBER' WHERE tenant_id=?", tenant);
        }
        assertThatThrownBy(() -> rotateWeb(input(kind, sid).client(), before.getTokenValue()))
                .isInstanceOf(OAuth2AuthenticationException.class);
        assertThat(jdbc.queryForObject("""
                SELECT idle_expires_at FROM iam_refresh_session s JOIN iam_refresh_token r USING(session_id)
                WHERE s.session_id=? AND r.consumed_at IS NULL AND s.last_refresh_at IS NULL
                """, Timestamp.class, sid).toInstant()).isEqualTo(before.getExpiresAt());
    }

    @Test
    void concurrentUseProducesOneSuccessThenRevokesOnlyThatSid() throws Exception {
        var first = create("WECHAT_MINI").refreshToken().getTokenValue();
        var other = store.create(input("WECHAT_MINI", UUID.randomUUID()), jwt -> {});
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<String> attempt = () -> {
                start.await();
                try {
                    store.refreshMini(first, mini);
                    return "issued";
                } catch (BusinessException ex) {
                    return ex.code().name();
                }
            };
            var one = pool.submit(attempt);
            var two = pool.submit(attempt);
            start.countDown();
            assertThat(java.util.List.of(one.get(), two.get())).containsExactlyInAnyOrder("issued", "REFRESH_REPLAY_DETECTED");
        }
        assertRevoked();
        store.refreshMini(other.refreshToken().getTokenValue(), mini);
    }
}
