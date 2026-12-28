package com.iam.auth;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;

import com.iam.auth.WechatRegistrations.Mapping;
import com.iam.auth.WechatTokenCache.CacheFailure;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.WechatPhoneVerifyProvider.PhoneToken;
import com.iam.identity.WechatStableTokenClient;
import com.iam.identity.WechatStableTokenClient.Token;
import com.iam.identity.WechatStableTokenClient.Usage;
import com.iam.identity.WechatTokenSettings;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@Component
@EnableConfigurationProperties(WechatTokenSettings.class)
final class WechatAccessTokens {
    private final WechatRegistrations registrations;
    private final WechatTokenCache cache;
    private final WechatStableTokenClient client;
    private final Clock clock;
    private final WechatTokenSettings settings;
    private final MeterRegistry metrics;
    private final Semaphore phone;
    private final Semaphore background;
    private long fallbackSecond;
    private int fallbackCount;

    WechatAccessTokens(WechatRegistrations registrations, WechatTokenCache cache, WechatStableTokenClient client,
                       Clock clock, WechatTokenSettings settings, MeterRegistry metrics) {
        this.registrations = registrations;
        this.cache = cache;
        this.client = client;
        this.clock = clock;
        this.settings = settings;
        this.metrics = metrics;
        this.phone = new Semaphore(settings.phoneConcurrency());
        this.background = new Semaphore(settings.backgroundConcurrency());
    }

    record Entry(Token token, UUID version, Instant refreshAt) {
        @Override public String toString() { return "Entry[REDACTED]"; }
    }

    record Credential(String appId, String accessToken, long expiresIn, UUID tokenVersion) {
        @Override public String toString() { return "Credential[REDACTED]"; }
    }

    PhoneToken forPhone(Mapping mapping) {
        Credential credential = obtain(mapping, Usage.PHONE, null);
        UUID version = credential.tokenVersion();
        return new PhoneToken(credential.accessToken(), () -> {
            try {
                cache.reject(WechatTokenCache.key(mapping), version);
            } catch (CacheFailure failure) {
                // 当前核验仍以 503 结束，拒绝反馈失败不能触发直取或重发。
                count(Usage.PHONE, "reject_error");
            }
        });
    }

    Credential forBackground(Mapping mapping, UUID rejectedVersion) {
        return obtain(mapping, Usage.BACKGROUND, rejectedVersion);
    }

    private Credential obtain(Mapping mapping, Usage usage, UUID rejectedVersion) {
        if (TransactionSynchronizationManager.isActualTransactionActive()) throw unavailable();
        Semaphore slots = usage == Usage.PHONE ? phone : background;
        if (!slots.tryAcquire()) {
            count(usage, "busy");
            throw unavailable();
        }
        try {
            registrations.requireCurrent(mapping);
            return shared(mapping, usage, rejectedVersion);
        } catch (CacheFailure failure) {
            count(usage, "cache_error");
            if (usage != Usage.PHONE || !allowFallback()) throw unavailable();
            count(usage, "fallback");
            return current(mapping, fetch(mapping, usage));
        } finally {
            slots.release();
        }
    }

    private Credential shared(Mapping mapping, Usage usage, UUID rejectedVersion) {
        String key = WechatTokenCache.key(mapping);
        long start = System.nanoTime();
        UUID owner = UUID.randomUUID();
        do {
            var snapshot = cache.read(key);
            Entry existing = snapshot.entry();
            boolean rejected = existing != null && existing.version().equals(rejectedVersion);
            // 迟到的旧版本拒绝不能触发新一轮刷新，仍须保证当前凭据有完整可用秒数。
            boolean usable = existing != null && (rejectedVersion == null
                    ? clock.instant().isBefore(existing.refreshAt())
                    : !clock.instant().plusSeconds(1).isAfter(existing.token().expiresAt()));
            if (usable && !rejected) {
                count(usage, "hit");
                return current(mapping, existing);
            }
            if (cache.claim(key, snapshot, rejected, owner, settings.lease())) {
                return refresh(mapping, usage, key, owner);
            }
            try {
                Thread.sleep(25);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw unavailable();
            }
        } while (System.nanoTime() - start < settings.waitTimeout().toNanos());
        count(usage, "wait_timeout");
        throw unavailable();
    }

    private Credential refresh(Mapping mapping, Usage usage, String key, UUID owner) {
        boolean published = false;
        try {
            Entry fresh = fetch(mapping, usage);
            registrations.requireCurrent(mapping);
            try {
                published = cache.publish(key, owner, fresh);
            } catch (CacheFailure failure) {
                // 已获取新凭据，禁止因写缓存失败再次调用微信。
                count(usage, "publish_error");
                if (usage != Usage.PHONE) throw unavailable();
                return current(mapping, fresh);
            }
            if (published) return current(mapping, fresh);
            // 原租约已过，只能读取新持有者发布的结果。
            count(usage, "lease_lost");
            var successor = cache.read(key).entry();
            if (successor == null || !clock.instant().isBefore(successor.refreshAt())) throw unavailable();
            return current(mapping, successor);
        } catch (CacheFailure failure) {
            throw unavailable();
        } finally {
            if (!published) {
                try {
                    cache.release(key, owner);
                } catch (CacheFailure failure) {
                    count(usage, "release_error");
                }
            }
        }
    }

    private Entry fetch(Mapping mapping, Usage usage) {
        registrations.requireCurrent(mapping);
        var app = registrations.app(mapping);
        count(usage, "fetch");
        Token token;
        try {
            token = metrics.timer("iam.wechat.token.duration", "usage", usage.name())
                    .record(() -> client.fetch(app, usage));
        } catch (BusinessException failure) {
            count(usage, "upstream_error");
            throw failure;
        }
        long seconds = token.remainingSeconds(clock);
        long lead = Math.min(seconds / 10, ThreadLocalRandom.current().nextLong(120, 181));
        return new Entry(token, UUID.randomUUID(), token.expiresAt().minusSeconds(Math.max(1, lead)));
    }

    private Credential current(Mapping mapping, Entry entry) {
        registrations.requireCurrent(mapping);
        Token token = entry.token();
        return new Credential(mapping.appId(), token.value(), token.remainingSeconds(clock), entry.version());
    }

    private synchronized boolean allowFallback() {
        long now = clock.instant().getEpochSecond();
        if (now != fallbackSecond) {
            fallbackSecond = now;
            fallbackCount = 0;
        }
        if (fallbackCount >= settings.fallbackPerSecond()) return false;
        fallbackCount++;
        return true;
    }

    private void count(Usage usage, String event) {
        metrics.counter("iam.wechat.token.events", "usage", usage.name(), "event", event).increment();
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
