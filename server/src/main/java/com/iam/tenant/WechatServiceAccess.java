package com.iam.tenant;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;

import com.iam.client.ClientIds;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.infrastructure.RedisRateLimiter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

@Component
@EnableConfigurationProperties(WechatServiceAccess.Settings.class)
public final class WechatServiceAccess {
    public static final String TOKEN = "/internal/iam/wechat/access-token";
    public static final String RECIPIENT = "/internal/iam/tenants/{tenant}/wechat/recipients/resolve";

    public enum Operation { WECHAT_TOKEN, WECHAT_RECIPIENT }
    public record Scope(String service, String product, UUID tenant, Operation operation) {}

    // C07 只允许 store-worker。按服务配置，不在轮换的两份证书上重复配置。
    @ConfigurationProperties(prefix = "iam.internal.wechat.store-worker", ignoreUnknownFields = false)
    record Settings(@DefaultValue Policy token, @DefaultValue Policy recipient) {}

    record Policy(@DefaultValue Set<String> clients, Integer perMinute,
                  @DefaultValue("2") int concurrency, @DefaultValue("2500ms") Duration timeout) {
        Policy {
            clients = Set.copyOf(clients);
            Assert.isTrue(clients.stream().allMatch(ClientIds::isBusiness), "Invalid WeChat client ID");
            Assert.isTrue(perMinute == null || perMinute > 0, "Invalid WeChat rate limit");
            Assert.isTrue(concurrency > 0 && timeout.toMillis() > 0 && timeout.compareTo(Duration.ofMinutes(1)) <= 0,
                    "Invalid WeChat concurrency or timeout");
        }
    }

    private final RedisRateLimiter limiter;
    private final MeterRegistry metrics;
    private final Settings settings;
    private final ThreadPoolExecutor token;
    private final ThreadPoolExecutor recipient;

    WechatServiceAccess(RedisRateLimiter limiter, MeterRegistry metrics, Settings settings) {
        this.limiter = limiter;
        this.metrics = metrics;
        this.settings = settings;
        token = pool(settings.token(), "token");
        recipient = pool(settings.recipient(), "recipient");
    }

    private ThreadPoolExecutor pool(Policy policy, String name) {
        var pool = new ThreadPoolExecutor(0, policy.concurrency(), 30, TimeUnit.SECONDS,
                new SynchronousQueue<>(), Thread.ofPlatform().name("iam-wechat-" + name + "-", 0).factory());
        metrics.gauge("iam.wechat.internal.active", io.micrometer.core.instrument.Tags.of("operation", name),
                pool, ThreadPoolExecutor::getActiveCount);
        return pool;
    }

    @PreDestroy
    void shutdown() {
        token.shutdownNow();
        recipient.shutdownNow();
    }

    private Policy policy(Operation operation) {
        return operation == Operation.WECHAT_TOKEN ? settings.token() : settings.recipient();
    }

    Scope admit(MemberServiceIdentity.Caller caller, UUID tenant, Operation operation) {
        caller.requireWechatWorker();
        var policy = policy(operation);
        if (policy.clients().isEmpty()) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        if (policy.perMinute() == null) throw unavailable();
        limiter.check(60, new RedisRateLimiter.Limit("wechat:" + caller.serviceId() + ":" + operation, policy.perMinute()));
        return new Scope(caller.serviceId(), caller.productCode(), tenant, operation);
    }

    // 先从严格解析的请求中核对客户端，再启动数据库或微信调用。两个操作不共享等待队列。
    public <T> T execute(Scope scope, Operation operation, String client, Supplier<T> work) {
        var policy = policy(operation);
        if (scope.operation() != operation || !policy.clients().contains(client)) {
            throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }
        var pool = operation == Operation.WECHAT_TOKEN ? token : recipient;
        Future<T> future;
        try {
            future = pool.submit(work::get);
        } catch (RejectedExecutionException busy) {
            throw unavailable();
        }
        try {
            return future.get(policy.timeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (ExecutionException failure) {
            if (failure.getCause() instanceof BusinessException business) throw business;
            throw unavailable();
        } catch (InterruptedException interrupted) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw unavailable();
        } catch (TimeoutException timeout) {
            // 即使驱动不能立刻取消，原工作线程也继续占用本操作的名额。
            future.cancel(true);
            throw unavailable();
        }
    }

    void record(Operation operation, String result, long start) {
        metrics.timer("iam.wechat.internal.duration", "operation", operation.name(), "result", result)
                .record(System.nanoTime() - start, TimeUnit.NANOSECONDS);
    }

    private static BusinessException unavailable() {
        return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE);
    }
}
