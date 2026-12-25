package com.iam.auth;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Set;

import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** 仅供进程内联调。无取码 HTTP 接口，不在日志或持久化存储中投递。 */
@Component
@Conditional(MockSmsGateway.DevelopmentOnly.class)
final class MockSmsGateway implements SmsGateway {
    static final class DevelopmentOnly implements Condition {
        private static final Set<String> ALLOWED = Set.of("local", "dev", "test");

        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            String[] profiles = context.getEnvironment().getActiveProfiles();
            return profiles.length > 0 && Arrays.stream(profiles).allMatch(ALLOWED::contains);
        }
    }

    private record Message(String code, Instant expiresAt) {
        @Override public String toString() { return "Message[REDACTED]"; }
    }

    private final LinkedHashMap<String, Message> inbox = new LinkedHashMap<>();
    private final Clock clock;
    private final SmsProperties properties;
    private final ConfigurableEnvironment environment;

    MockSmsGateway(Clock clock, SmsProperties properties, ConfigurableEnvironment environment) {
        this.clock = clock;
        this.properties = properties;
        this.environment = environment;
    }

    @Override
    public synchronized void send(String phone, SmsPurpose purpose, String code) {
        String key = key(phone, purpose);
        inbox.putLast(key, new Message(code, clock.instant().plusSeconds(properties.ttlSeconds())));
        if (inbox.size() > properties.totalPerHour()) inbox.pollFirstEntry();
    }

    synchronized String take(String normalizedPhone, SmsPurpose purpose) {
        Message message = inbox.remove(key(normalizedPhone, purpose));
        return message != null && clock.instant().isBefore(message.expiresAt()) ? message.code() : null;
    }

    @Scheduled(fixedDelay = 30_000)
    synchronized void purgeExpired() {
        Instant now = clock.instant();
        inbox.values().removeIf(message -> !now.isBefore(message.expiresAt()));
    }

    private String key(String phone, SmsPurpose purpose) {
        return AuthDigest.hmac(environment, "iam:sms:mock:" + purpose + ":" + phone);
    }
}
