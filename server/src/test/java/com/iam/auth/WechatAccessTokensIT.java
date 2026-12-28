package com.iam.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.auth.WechatRegistrations.Mapping;
import com.iam.client.ClientService;
import com.iam.identity.WechatPhoneVerifyProvider.MiniApp;
import com.iam.identity.WechatStableTokenClient.Usage;
import com.iam.identity.WechatStableTokenClient;
import com.iam.identity.WechatStableTokenClient.Token;
import com.iam.identity.WechatTokenSettings;
import com.iam.infrastructure.WechatSecrets;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import com.iam.support.AdjustableClock;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class WechatAccessTokensIT extends ContainerIntegrationTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired StringRedisTemplate redis;
    @Autowired WechatSecrets secrets;
    @Autowired ObjectMapper json;
    @Autowired WechatRegistrations registrations;
    @Autowired ClientService clients;
    @Autowired TransactionTemplate transaction;
    @Autowired WechatTokenSettings settings;
    private final SimpleMeterRegistry metrics = new SimpleMeterRegistry();

    private final AdjustableClock clock = new AdjustableClock(Instant.parse("2026-12-28T01:00:00Z"));
    private final WechatStableTokenClient upstream = mock(WechatStableTokenClient.class);
    private final AtomicInteger requests = new AtomicInteger();
    private UUID actor;
    private UUID product;
    private Mapping app;
    private WechatAccessTokens first;
    private WechatAccessTokens second;

    @BeforeEach
    void setup() {
        actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('WXTEST','微信')
                ON CONFLICT(product_code) DO UPDATE SET status='ACTIVE' RETURNING id
                """, UUID.class);
        app = register();
        first = instance();
        second = instance();
        when(upstream.fetch(any(), any())).thenAnswer(call -> response(requests.incrementAndGet()));
    }

    private WechatAccessTokens instance() {
        var cache = new WechatTokenCache(redis, secrets, json, clock, settings);
        return new WechatAccessTokens(new WechatRegistrations(jdbc, secrets), cache, upstream, clock, settings, metrics);
    }

    private Mapping register() {
        var body = json.createObjectNode().put("client_name", "微信").put("product_id", product.toString())
                .put("client_type", "WECHAT_MINI").put("wechat_app_id", "wx" + UUID.randomUUID())
                .put("wechat_app_secret", "mock-secret");
        return registrations.requireActiveProduct(clients.register(actor, body).client().clientId()).mapping();
    }

    private Mapping replace(String appId) {
        clients.configure(actor, app.clientId(), json.createObjectNode().put("wechat_app_id", appId)
                .put("wechat_app_secret", "replacement-secret"));
        return registrations.requireActiveProduct(app.clientId()).mapping();
    }

    private Token response(int n) {
        assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isFalse();
        return new Token("private-token-" + n, clock.instant().plusSeconds(7200));
    }

    @Test
    void separateInstancesShareOnlyEncryptedValuesAndRefreshBeforeExpiration() {
        var other = register();
        assertThat(first.forPhone(app).value()).isEqualTo("private-token-1");
        clock.advance(Duration.ofMillis(1234));
        var cached = second.forBackground(app, null);
        assertThat(cached.expiresIn()).isEqualTo(7198);
        assertThat(cached.appId()).isEqualTo(app.appId());
        assertThat(cached.accessToken()).isEqualTo("private-token-1");
        assertThat(cached.toString()).doesNotContain("private-token", app.appId());
        String key = WechatTokenCache.key(app);
        assertThat(key).doesNotContain(app.appId(), app.clientId(), app.credentialFingerprint());
        assertThat(redis.opsForValue().get(key)).doesNotContain("private-token", "mock-secret", app.appId(),
                cached.tokenVersion().toString());
        assertThat(redis.getExpire(key)).isBetween(1L, 7200L);
        assertThat(first.forPhone(other).value()).isEqualTo("private-token-2");
        clock.advance(Duration.ofSeconds(7100));
        assertThat(second.forBackground(app, UUID.randomUUID()).tokenVersion()).isEqualTo(cached.tokenVersion());
        assertThat(second.forBackground(app, null).tokenVersion()).isNotEqualTo(cached.tokenVersion());
        assertThat(first.forPhone(app).value()).isEqualTo("private-token-3");
        assertThat(requests).hasValue(3);
    }

    @Test
    void mixedColdStartAndConcurrentRejectionEachFetchOnce() throws Exception {
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        pauseFirstRequest(started, resume);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var phone = workers.submit(() -> first.forPhone(app).value());
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            var background = workers.submit(() -> second.forBackground(app, null));
            var another = workers.submit(() -> second.forPhone(app).value());
            resume.countDown();
            var original = background.get();
            assertThat(phone.get()).isEqualTo(original.accessToken()).isEqualTo(another.get());
            assertThat(requests).hasValue(1);
            var retry = workers.submit(() -> first.forBackground(app, original.tokenVersion()));
            var concurrent = workers.submit(() -> second.forBackground(app, original.tokenVersion()));
            var renewed = retry.get();
            assertThat(concurrent.get()).isEqualTo(renewed);
            assertThat(renewed.tokenVersion()).isNotEqualTo(original.tokenVersion());
            assertThat(second.forBackground(app, original.tokenVersion())).isEqualTo(renewed);
            assertThatThrownBy(() -> first.forBackground(app, renewed.tokenVersion()))
                    .hasMessage("AUTH_STATE_UNAVAILABLE");
            assertThat(requests).hasValue(2);
        }
    }

    @Test
    void latePhoneRejectionCannotDiscardSuccessorAndRetriesShareCooldown() throws Exception {
        var rejected = first.forPhone(app);
        var late = second.forPhone(app);
        assertThat(rejected.toString()).doesNotContain(rejected.value());
        rejected.onRejected().run();
        assertThat(requests).hasValue(1);

        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var phone = workers.submit(() -> first.forPhone(app));
            var background = workers.submit(() -> second.forBackground(app, null));
            var renewed = phone.get();
            assertThat(renewed.value()).isEqualTo("private-token-2").isEqualTo(background.get().accessToken());
            late.onRejected().run();
            assertThat(second.forPhone(app).value()).isEqualTo(renewed.value());
            renewed.onRejected().run();
            assertThatThrownBy(() -> first.forPhone(app)).hasMessage("AUTH_STATE_UNAVAILABLE");
            assertThatThrownBy(() -> second.forBackground(app, null)).hasMessage("AUTH_STATE_UNAVAILABLE");
            assertThat(requests).hasValue(2);
        }
    }

    @Test
    void failedRejectionFeedbackDoesNotFetchAgainOrExposeCacheErrors() {
        var cache = spy(new WechatTokenCache(redis, secrets, json, clock, settings));
        var instance = new WechatAccessTokens(registrations, cache, upstream, clock, settings, metrics);
        var token = instance.forPhone(app);
        doThrow(new WechatTokenCache.CacheFailure()).when(cache).reject(any(), any());
        token.onRejected().run();
        assertThat(requests).hasValue(1);
        assertThat(metrics.get("iam.wechat.token.events").tags("usage", "PHONE", "event", "reject_error")
                .counter().count()).isEqualTo(1);
    }

    @Test
    void expiredLeaseOwnerCannotPublishOrReleaseSuccessorValue() throws Exception {
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        pauseFirstRequest(started, resume);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var late = workers.submit(() -> first.forBackground(app, null));
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            String lease = WechatTokenCache.key(app) + ":lease";
            assertThat(redis.getExpire(lease)).isPositive();
            redis.expire(lease, Duration.ZERO);
            var successor = second.forBackground(app, null);
            resume.countDown();
            assertThat(late.get()).isEqualTo(successor);
            assertThat(first.forPhone(app).value()).isEqualTo("private-token-2");
            assertThat(requests).hasValue(2);
        }
    }

    @Test
    void replacementDuringFetchRejectsOldMappingAndCannotPopulateEitherCache() throws Exception {
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        pauseFirstRequest(started, resume);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var late = workers.submit(() -> first.forPhone(app).value());
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            var replacement = replace(app.appId());
            assertThat(second.forPhone(replacement).value()).isEqualTo("private-token-2");
            resume.countDown();
            assertThatThrownBy(late::get).hasRootCauseMessage("INVALID_CREDENTIALS");
            assertThat(redis.hasKey(WechatTokenCache.key(app))).isFalse();
            assertThat(first.forPhone(replacement).value()).isEqualTo("private-token-2");
            verify(upstream).fetch(new MiniApp(app.appId(), "replacement-secret"), Usage.PHONE);
            assertThat(requests).hasValue(2);
        }
    }

    private void pauseFirstRequest(CountDownLatch started, CountDownLatch resume) {
        doAnswer(call -> {
            int n = requests.incrementAndGet();
            if (n == 1) {
                started.countDown();
                assertThat(resume.await(8, TimeUnit.SECONDS)).isTrue();
            }
            return response(n);
        }).when(upstream).fetch(any(), any());
    }

    @Test
    void hotValuesDoNotBypassReplacementOrProductStatus() {
        first.forPhone(app);
        var rotated = replace(app.appId());
        assertThatThrownBy(() -> second.forPhone(app)).hasMessage("INVALID_CREDENTIALS");
        assertThat(second.forPhone(rotated).value()).isEqualTo("private-token-2");
        var moved = replace("wx" + UUID.randomUUID());
        assertThatThrownBy(() -> first.forBackground(rotated, null)).hasMessage("INVALID_CREDENTIALS");
        assertThat(first.forPhone(moved).value()).isEqualTo("private-token-3");
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        assertThatThrownBy(() -> second.forBackground(moved, null)).hasMessage("ACCESS_DENIED");
        assertThat(requests).hasValue(3);
    }

    @Test
    void transactionCannotHoldConnectionAcrossWechatRequest() {
        assertThatThrownBy(() -> transaction.execute(status -> first.forPhone(app)))
                .hasMessage("AUTH_STATE_UNAVAILABLE");
        verifyNoInteractions(upstream);
    }

    @Test
    void encryptedEntryIsBoundToItsOwnRegistration() {
        var other = register();
        first.forPhone(app);
        String raw = redis.opsForValue().get(WechatTokenCache.key(app));
        redis.opsForValue().set(WechatTokenCache.key(other), raw, Duration.ofSeconds(30));
        assertThatThrownBy(() -> second.forBackground(other, null)).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(second.forPhone(other).value()).isEqualTo("private-token-2");
        assertThat(first.forPhone(app).value()).isEqualTo("private-token-1");
        assertThat(requests).hasValue(2);
    }

    @Test
    void damagedOrNonExpiringCacheAllowsOnlyBoundedPhoneFallback() {
        String key = WechatTokenCache.key(app);
        redis.opsForValue().set(key, "invalid", Duration.ofSeconds(30));
        assertThatThrownBy(() -> first.forBackground(app, null)).hasMessage("AUTH_STATE_UNAVAILABLE").hasNoCause();
        assertThat(requests).hasValue(0);
        assertThat(first.forPhone(app).value()).isEqualTo("private-token-1");
        assertThat(first.forPhone(app).value()).isEqualTo("private-token-2");
        assertThatThrownBy(() -> first.forPhone(app)).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(requests).hasValue(2);
        assertThat(redis.opsForValue().get(key)).isEqualTo("invalid");
        redis.opsForValue().set(key, "invalid");
        assertThatThrownBy(() -> second.forBackground(app, null)).hasMessage("AUTH_STATE_UNAVAILABLE");
        redis.delete(key);
        assertThat(second.forBackground(app, null).accessToken()).isEqualTo("private-token-3");
        assertThat(first.forPhone(app).value()).isEqualTo("private-token-3");
        assertThat(requests).hasValue(3);
        assertThat(metrics.get("iam.wechat.token.events").tags("usage", "PHONE", "event", "fallback")
                .counter().count()).isEqualTo(2);
        assertThat(metrics.getMeters()).allSatisfy(meter -> assertThat(meter.getId().toString())
                .doesNotContain("private-token", app.appId(), app.clientId(), "mock-secret", key));
    }

    @Test
    void redisUnavailableAndSlowCommandsDoNotExposeErrorsOrConsumePhoneCapacityForBackground() {
        StringRedisTemplate broken = mock(StringRedisTemplate.class);
        var unavailable = new WechatAccessTokens(registrations,
                new WechatTokenCache(broken, secrets, json, clock, settings), upstream, clock, settings, metrics);
        when(broken.execute(org.mockito.ArgumentMatchers.<RedisScript<String>>any(), anyList(), any(Object[].class)))
                .thenThrow(new org.springframework.data.redis.RedisConnectionFailureException("mock-secret"))
                .thenAnswer(call -> {
                    Thread.sleep(5000);
                    return "";
                });
        assertThatThrownBy(() -> unavailable.forBackground(app, null))
                .hasMessage("AUTH_STATE_UNAVAILABLE").hasNoCause();
        long start = System.nanoTime();
        assertThat(unavailable.forPhone(app).value()).isEqualTo("private-token-1");
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
        assertThat(requests).hasValue(1);
    }

    @Test
    void failedPublicationDoesNotFetchTwiceOrIssueBackgroundCredential() {
        var cache = spy(new WechatTokenCache(redis, secrets, json, clock, settings));
        doThrow(new WechatTokenCache.CacheFailure()).when(cache).publish(any(), any(), any());
        var instance = new WechatAccessTokens(registrations, cache, upstream, clock, settings, metrics);
        assertThat(instance.forPhone(app).value()).isEqualTo("private-token-1");
        assertThatThrownBy(() -> instance.forBackground(app, null)).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(requests).hasValue(2);
        assertThat(redis.hasKey(WechatTokenCache.key(app) + ":lease")).isFalse();
    }

    @Test
    void saturatedBackgroundCannotBorrowPhoneSlots() throws Exception {
        settings = new WechatTokenSettings(1, 1, 1, settings.cacheTimeout(), settings.waitTimeout(),
                settings.connectTimeout(), settings.phoneTimeout(), settings.backgroundTimeout());
        var limited = instance();
        var other = register();
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        pauseFirstRequest(started, resume);
        try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
            var waiting = workers.submit(() -> limited.forBackground(app, null));
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            assertThatThrownBy(() -> limited.forBackground(other, null)).hasMessage("AUTH_STATE_UNAVAILABLE");
            assertThat(limited.forPhone(other).value()).isEqualTo("private-token-2");
            resume.countDown();
            assertThat(waiting.get().accessToken()).isEqualTo("private-token-1");
            assertThat(limited.forBackground(other, null).accessToken()).isEqualTo("private-token-2");
            verify(upstream).fetch(any(), eq(Usage.PHONE));
            verify(upstream).fetch(any(), eq(Usage.BACKGROUND));
            assertThat(requests).hasValue(2);
        }
    }
}
