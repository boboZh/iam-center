package com.iam.auth;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import com.iam.support.AdjustableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

class MockSmsGatewayTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withBean(AdjustableClock.class, () -> new AdjustableClock(Instant.EPOCH))
            .withUserConfiguration(SmsProperties.class, MockSmsGateway.class)
            .withPropertyValues("IAM_SMS_ALIYUN_ENABLED=false");

    @ParameterizedTest
    @ValueSource(strings = {"dev", "local", "local,dev"})
    void explicitDevelopmentProfilesOnly(String profiles) {
        runner.withPropertyValues("spring.profiles.active=" + profiles)
                .run(context -> assertThat(context).hasSingleBean(SmsGateway.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {"test", "dev,test", "prod", "production", "staging", "prod,dev", "local,production", "test,other"})
    void unknownOrMixedProfilesCannotEnableMock(String profiles) {
        runner.withPropertyValues("spring.profiles.active=" + profiles, "iam.sms.mock=true")
                .run(context -> assertThat(context).doesNotHaveBean(SmsGateway.class));
    }

    @Test
    void defaultProfileDoesNotEnableMock() {
        runner.withPropertyValues("spring.profiles.default=local", "iam.sms.mock=true")
                .run(context -> assertThat(context).doesNotHaveBean(SmsGateway.class));
    }

    @Test
    void onlyLatestMessageIsReadableOnceBeforeExpiry() {
        var time = new AdjustableClock(Instant.EPOCH);
        var environment = new MockEnvironment().withProperty("IAM_JWK_KEK",
                Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]));
        var gateway = new MockSmsGateway(time, new SmsProperties(300, 5, 60, 5, 10, 60, 1000), environment);
        String phone = "13800000000";
        gateway.send(phone, SmsPurpose.LOGIN, "100000");
        gateway.send(phone, SmsPurpose.LOGIN, "000001");
        gateway.send(phone, SmsPurpose.SET_PASSWORD, "000002");
        assertThat(gateway.take("13800000001", SmsPurpose.LOGIN)).isNull();
        assertThat(gateway.take(phone, SmsPurpose.LOGIN)).isEqualTo("000001");
        assertThat(gateway.take(phone, SmsPurpose.LOGIN)).isNull();
        time.advance(Duration.ofSeconds(300));
        assertThat(gateway.take(phone, SmsPurpose.SET_PASSWORD)).isNull();
    }

    @Test
    void invalidConfigurationFailsAtStartup() {
        runner.withPropertyValues("iam.sms.ip-per-hour=0")
                .run(context -> assertThat(context).hasFailed());
    }
}
