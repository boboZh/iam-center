package com.iam.common;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import com.iam.support.AdjustableClock;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class ClockConfigurationTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(ClockConfiguration.class);

    @Test
    void providesOneUtcClock() {
        runner.run(context -> {
            assertThat(context).hasSingleBean(Clock.class);
            assertThat(context.getBean(Clock.class).getZone()).isEqualTo(ZoneOffset.UTC);
        });
    }

    @Test
    void injectedTestClockReachesExpiryWithoutWaiting() {
        Instant start = Instant.parse("2026-01-01T23:30:00Z");
        AdjustableClock testClock = new AdjustableClock(start);
        runner.withBean(AdjustableClock.class, () -> testClock, bean -> bean.setPrimary(true))
                .run(context -> {
                    Clock clock = context.getBean(Clock.class);
                    Clock local = clock.withZone(ZoneOffset.ofHours(8));
                    Instant expiry = Instant.now(clock).plus(Duration.ofMinutes(30));

                    testClock.advance(Duration.ofMinutes(30).minusMillis(1));
                    assertThat(Instant.now(clock)).isBefore(expiry);
                    testClock.advance(Duration.ofMillis(1));
                    assertThat(Instant.now(clock)).isEqualTo(expiry);
                    assertThat(LocalDateTime.now(local)).isEqualTo("2026-01-02T08:00:00");
                });
    }
}
