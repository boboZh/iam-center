package com.iam.tenant;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.infrastructure.RedisRateLimiter;
import com.iam.tenant.WechatServiceAccess.Policy;
import com.iam.tenant.WechatServiceAccess.Settings;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static com.iam.tenant.WechatServiceAccess.Operation.*;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class WechatServiceAccessTest {
    private final String client = ClientIds.newBusinessClientId();
    private final MemberServiceIdentity.Caller worker = new MemberServiceIdentity.Caller("store-worker", "FORM", List.of());
    private final RedisRateLimiter limiter = mock(RedisRateLimiter.class);
    private final Policy granted = new Policy(Set.of(client), 3, 1, Duration.ofSeconds(2));
    private WechatServiceAccess access;

    private void configure(Policy token, Policy recipient) {
        access = new WechatServiceAccess(limiter, new SimpleMeterRegistry(), new Settings(token, recipient));
    }

    @AfterEach
    void shutdown() {
        access.shutdown();
    }

    @Test
    void missingGrantAndMissingCapacityDenyBeforeRateLimit() {
        configure(new Policy(Set.of(), 7, 1, Duration.ofSeconds(1)),
                new Policy(Set.of(client), null, 1, Duration.ofSeconds(1)));
        assertThatThrownBy(() -> access.admit(worker, null, WECHAT_TOKEN)).hasMessage("ACCESS_DENIED");
        assertThatThrownBy(() -> access.admit(worker, UUID.randomUUID(), WECHAT_RECIPIENT))
                .hasMessage("AUTH_STATE_UNAVAILABLE");
        verifyNoInteractions(limiter);
    }

    @Test
    void authorizationIsExactAndOperationSpecific() {
        configure(granted, granted);
        var scope = access.admit(worker, null, WECHAT_TOKEN);
        assertThatThrownBy(() -> access.execute(scope, WECHAT_TOKEN, ClientIds.newBusinessClientId(), () -> true))
                .hasMessage("ACCESS_DENIED");
        assertThatThrownBy(() -> access.execute(scope, WECHAT_RECIPIENT, client, () -> true))
                .hasMessage("ACCESS_DENIED");
        assertThatThrownBy(() -> access.execute(scope, WECHAT_TOKEN, client, () -> {
            throw new IllegalStateException("mock-sensitive");
        })).isInstanceOf(BusinessException.class).hasMessage("AUTH_STATE_UNAVAILABLE").hasNoCause();
    }

    @Test
    void fullTokenPoolDoesNotQueueOrBlockRecipients() throws Exception {
        configure(granted, granted);
        var token = access.admit(worker, null, WECHAT_TOKEN);
        var recipient = access.admit(worker, UUID.randomUUID(), WECHAT_RECIPIENT);
        var start = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        try (var executor = Executors.newSingleThreadExecutor()) {
            var pending = executor.submit(() -> access.execute(token, WECHAT_TOKEN, client, () -> {
                start.countDown();
                try {
                    return release.await(2, TimeUnit.SECONDS);
                } catch (InterruptedException ex) {
                    return false;
                }
            }));
            try {
                assertThat(start.await(1, TimeUnit.SECONDS)).isTrue();
                assertThatThrownBy(() -> access.execute(token, WECHAT_TOKEN, client, () -> true))
                        .hasMessage("AUTH_STATE_UNAVAILABLE");
                assertThat(access.execute(recipient, WECHAT_RECIPIENT, client, () -> true)).isTrue();
            } finally {
                release.countDown();
            }
            assertThat(pending.get()).isTrue();
        }
    }

    @Test
    void timeoutCancelsWork() throws Exception {
        configure(new Policy(Set.of(client), 3, 1, Duration.ofMillis(150)), granted);
        var scope = access.admit(worker, null, WECHAT_TOKEN);
        var cancelled = new CountDownLatch(1);
        assertThatThrownBy(() -> access.execute(scope, WECHAT_TOKEN, client, () -> {
            try {
                return cancelled.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException ex) {
                cancelled.countDown();
                return false;
            }
        })).hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(cancelled.await(1, TimeUnit.SECONDS)).isTrue();
    }
}
