package com.iam.auth;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import com.iam.common.BusinessException;
import com.iam.common.SessionDigest;
import com.iam.infrastructure.AuthStateTransactions;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Import(PortalSessionIT.Time.class)
@TestPropertySource(properties = "iam.issuer=https://iam.test")
class PortalSessionIT extends ContainerIntegrationTest {
    @TestConfiguration
    static class Time {
        @Bean @Primary
        AdjustableClock adjustableClock(Clock clock) {
            return new AdjustableClock(clock.instant().truncatedTo(ChronoUnit.SECONDS));
        }
    }

    @Autowired PortalSession portal;
    @Autowired JdbcTemplate jdbc;
    @Autowired AdjustableClock clock;
    @Autowired AuthStateTransactions transactions;
    private static final AtomicLong PHONES = new AtomicLong(13900000000L);
    private final UUID account = UUID.randomUUID();

    @BeforeEach
    void account() {
        jdbc.update("""
                INSERT INTO iam_account(account_id,phone,password_hash,display_name,account_type)
                VALUES (?,?,'unused','SSO test','PERSONAL')
                """, account, Long.toString(PHONES.incrementAndGet()));
    }

    private MockHttpServletRequest request(String value) {
        var request = new MockHttpServletRequest();
        request.setCookies(new Cookie(PortalSession.COOKIE, value));
        return request;
    }

    private Instant time(String hash, String column) {
        // 列名仅取本测试常量，不来自输入。
        return jdbc.queryForObject("SELECT " + column + " FROM iam_sso_session WHERE session_hash=?",
                Timestamp.class, hash).toInstant();
    }

    @Test
    void createsIndependentCookiesAndPersistsOnlyDigestsWithFixedDeadlines() {
        Instant now = clock.instant();
        var first = portal.create(account, 1);
        var second = portal.create(account, 1);
        assertThat(Base64.getUrlDecoder().decode(first.cookie())).hasSize(32);
        assertThat(first.cookie()).doesNotContain("=").isNotEqualTo(second.cookie());
        assertThat(first.identity().hash()).isEqualTo(SessionDigest.hash(first.cookie()));
        assertThat(first.csrfToken()).isEqualTo(PortalSession.csrf(first.cookie()));
        assertThat(first.toString()).doesNotContain(first.cookie(), first.csrfToken());
        assertThat(first.setCookie()).contains("__Host-iam=" + first.cookie(), "Path=/", "Secure", "HttpOnly", "SameSite=Lax")
                .doesNotContain("Domain=");
        assertThat(time(first.identity().hash(), "idle_expires_at")).isEqualTo(now.plus(Duration.ofHours(8)));
        assertThat(time(first.identity().hash(), "absolute_expires_at")).isEqualTo(now.plus(Duration.ofHours(24)));
        assertThat(jdbc.queryForList("SELECT session_hash FROM iam_sso_session WHERE account_id=?", String.class, account))
                .containsExactlyInAnyOrder(first.identity().hash(), second.identity().hash());
    }

    @Test
    void reuseExtendsIdleButNeverAbsoluteDeadline() {
        var created = portal.create(account, 1);
        String hash = created.identity().hash();
        Instant absolute = time(hash, "absolute_expires_at");
        for (int i = 0; i < 3; i++) {
            clock.advance(Duration.ofHours(7));
            assertThat(portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS)).isEqualTo(created.identity());
        }
        assertThat(time(hash, "last_seen_at")).isEqualTo(clock.instant());
        assertThat(time(hash, "idle_expires_at")).isEqualTo(absolute);
        assertThat(time(hash, "absolute_expires_at")).isEqualTo(absolute);
        clock.advance(Duration.ofHours(3));
        assertThatThrownBy(() -> portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS))
                .isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED");
    }

    @Test
    void idleDeadlineIsExclusiveAndFailedReuseDoesNotRenew() {
        var created = portal.create(account, 1);
        Instant idle = time(created.identity().hash(), "idle_expires_at");
        clock.advance(Duration.ofHours(8));
        assertThatThrownBy(() -> portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS))
                .isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED");
        assertThat(time(created.identity().hash(), "idle_expires_at")).isEqualTo(idle);
    }

    @Test
    void backwardsClockDoesNotReduceStoredTimes() {
        var created = portal.create(account, 1);
        clock.advance(Duration.ofHours(1));
        portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS);
        Instant seen = time(created.identity().hash(), "last_seen_at");
        Instant idle = time(created.identity().hash(), "idle_expires_at");
        clock.advance(Duration.ofMinutes(-5));
        portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS);
        assertThat(time(created.identity().hash(), "last_seen_at")).isEqualTo(seen);
        assertThat(time(created.identity().hash(), "idle_expires_at")).isEqualTo(idle);
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "version", "revoked", "guard"})
    void reuseRechecksAccountAndRevocation(String change) {
        var created = portal.create(account, 1);
        Instant seen = time(created.identity().hash(), "last_seen_at");
        switch (change) {
            case "disabled" -> jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
            case "version" -> jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", account);
            case "revoked" -> portal.logout(created.identity());
            case "guard" -> guard();
            default -> throw new AssertionError(change);
        }
        clock.advance(Duration.ofMinutes(1));
        assertThatThrownBy(() -> portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS)).isInstanceOf(BusinessException.class)
                .hasMessage(change.equals("guard") ? "AUTH_STATE_UNAVAILABLE" : "SESSION_REVOKED");
        assertThat(time(created.identity().hash(), "last_seen_at")).isEqualTo(seen);
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "version", "guard"})
    void cannotCreateFromInvalidAccountContext(String change) {
        switch (change) {
            case "disabled" -> jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
            case "version" -> jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", account);
            case "guard" -> guard();
            default -> throw new AssertionError(change);
        }
        assertThatThrownBy(() -> portal.create(account, 1)).isInstanceOf(BusinessException.class)
                .hasMessage(change.equals("guard") ? "AUTH_STATE_UNAVAILABLE" : "SESSION_REVOKED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account))
                .isZero();
    }

    @Test
    void globalLogoutRevokesEveryCreatedSsoAndOldVersionCannotCreateAnother() {
        var first = portal.create(account, 1);
        var second = portal.create(account, 1);
        portal.logoutAll(first.identity());
        assertThatThrownBy(() -> portal.reuse(request(second.cookie()), TenantAuthorizationFlow.Entry.BUSINESS))
                .isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED");
        assertThatThrownBy(() -> portal.create(account, 1))
                .isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=? AND revoked_at IS NULL",
                Integer.class, account)).isZero();
        assertThat(portal.create(account, 2).identity().version()).isEqualTo(2);
    }

    @Test
    void cookieReadsDoNotAuthorizeWritesWithoutOriginAndCsrf() {
        var created = portal.create(account, 1);
        var request = request(created.cookie());
        assertThat(portal.reuse(request, TenantAuthorizationFlow.Entry.BUSINESS)).isEqualTo(created.identity());
        assertThatThrownBy(() -> portal.authenticate(request)).isInstanceOf(BusinessException.class).hasMessage("ACCESS_DENIED");
        request.addHeader("Origin", "https://iam.test");
        request.addHeader("X-CSRF-Token", created.csrfToken());
        assertThat(portal.authenticate(request)).isEqualTo(created.identity());
    }

    @Test
    void rejectsMissingUnknownAndDuplicateCookies() {
        assertThatThrownBy(() -> portal.reuse(new MockHttpServletRequest(), TenantAuthorizationFlow.Entry.BUSINESS))
                .isInstanceOf(BusinessException.class).hasMessage("INVALID_CREDENTIALS");
        assertThatThrownBy(() -> portal.reuse(request("unknown"), TenantAuthorizationFlow.Entry.BUSINESS))
                .isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED");
        var created = portal.create(account, 1);
        var request = request(created.cookie());
        request.setCookies(new Cookie(PortalSession.COOKIE, created.cookie()), new Cookie(PortalSession.COOKIE, "other"));
        assertThatThrownBy(() -> portal.reuse(request, TenantAuthorizationFlow.Entry.BUSINESS))
                .isInstanceOf(BusinessException.class).hasMessage("INVALID_CREDENTIALS");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void waitingForAccountStateLockCannotBypassConcurrentRevocation(boolean reuse) throws Exception {
        var created = portal.create(account, 1);
        var locked = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var change = workers.submit(() -> transactions.execute(List.of("iam:account:ver:" + account), ordered -> {
                locked.countDown();
                try {
                    if (!release.await(10, TimeUnit.SECONDS)) throw new AssertionError("Timed out");
                } catch (InterruptedException failure) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(failure);
                }
                jdbc.update("UPDATE iam_account SET account_token_version=2 WHERE account_id=?", account);
            }));
            try {
                assertThat(locked.await(10, TimeUnit.SECONDS)).isTrue();
                var attempt = workers.submit(() -> assertThatThrownBy(() -> {
                    if (reuse) portal.reuse(request(created.cookie()), TenantAuthorizationFlow.Entry.BUSINESS);
                    else portal.create(account, 1);
                }).isInstanceOf(BusinessException.class).hasMessage("SESSION_REVOKED"));
                release.countDown();
                change.get(10, TimeUnit.SECONDS);
                attempt.get(10, TimeUnit.SECONDS);
            } finally {
                release.countDown();
            }
        }
    }

    private void guard() {
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,?)",
                "iam:account:ver:" + account, UUID.randomUUID());
    }
}
