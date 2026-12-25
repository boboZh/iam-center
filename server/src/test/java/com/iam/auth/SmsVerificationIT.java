package com.iam.auth;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.GlobalExceptionHandler;
import com.iam.common.SessionDigest;
import com.iam.identity.PhoneVerifyProvider;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.verify;

@ExtendWith(OutputCaptureExtension.class)
class SmsVerificationIT extends ContainerIntegrationTest {
    private static final String PHONE = "13800000000";
    private static final String FLOW = SessionDigest.hash("portal-flow");
    private static final SmsContext LOGIN = new SmsContext(SmsPurpose.LOGIN, PHONE, FLOW, null);
    @Autowired SmsVerificationService service;
    @Autowired PhoneVerifyProvider<SmsContext> provider;
    @Autowired StringRedisTemplate redis;
    @Autowired JdbcTemplate jdbc;
    @MockitoBean SmsGateway gateway;
    private final AtomicReference<String> received = new AtomicReference<>();

    @BeforeEach
    void prepare() {
        request("192.0.2.1");
        redis.delete(redis.keys("iam:sms:*"));
        redis.delete(redis.keys("iam:limit:sms:*"));
        redis.delete(redis.keys("iam:alert:SMS_SEND:*"));
        doAnswer(call -> {
            received.set(call.getArgument(2));
            return null;
        }).when(gateway).send(anyString(), any(), anyString());
    }

    private static void request(String peer) {
        var request = new MockHttpServletRequest();
        request.setRemoteAddr(peer);
        request.addHeader("X-Real-IP", "203.0.113.88");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    private void endCooldown() {
        redis.delete(redis.keys("iam:limit:sms:resend:*"));
    }

    @ParameterizedTest
    @EnumSource(SmsPurpose.class)
    void onlyMatchingContextMayConsumeOnce(SmsPurpose purpose) {
        UUID id = purpose == SmsPurpose.ACCEPT_INVITATION ? UUID.randomUUID() : null;
        var context = new SmsContext(purpose, "+86 138 0000 0000", FLOW, id);
        service.send(context);
        String code = received.get();
        assertThat(code).matches("[0-9]{6}");
        verify(gateway).send(PHONE, purpose, code);
        assertThat(provider.method()).isEqualTo(PhoneVerifyProvider.Method.SMS_CODE);
        invalid(new SmsContext(purpose, "13800000001", FLOW, id), code);
        invalid(new SmsContext(purpose, PHONE, SessionDigest.hash("other"), id), code);
        if (id != null) invalid(new SmsContext(purpose, PHONE, FLOW, UUID.randomUUID()), code);
        invalid(purpose == SmsPurpose.LOGIN ? new SmsContext(SmsPurpose.RESET_PASSWORD, PHONE, FLOW, null) : LOGIN, code);
        assertThat(provider.verify(context, code)).isEqualTo(PHONE);
        invalid(context, code);
        assertThat(redis.keys("iam:sms:code:*")).isEmpty();
        for (String table : List.of("iam_account", "iam_tenant_invitation", "iam_account_tenant", "iam_sso_session")) {
            assertThat(jdbc.queryForObject("SELECT count(*) FROM " + table
                    + (table.equals("iam_account") ? " WHERE account_type='PERSONAL'" : ""), Integer.class)).isZero();
        }
    }

    @Test
    void errorsPreserveExpiryAndFifthErrorInvalidates(CapturedOutput output) {
        service.send(LOGIN);
        String key = onlyKey();
        assertThat(key).matches("iam:sms:code:[0-9a-f]{64}");
        assertThat(redis.opsForValue().get(key)).matches("[0-9a-f]{64}:0");
        assertThat(redis.getExpire(key)).isBetween(295L, 300L);
        redis.expire(key, Duration.ofSeconds(40));
        for (int i = 1; i <= 4; i++) invalid(LOGIN, wrong(received.get()));
        assertThat(redis.opsForValue().get(key)).endsWith(":4");
        assertThat(redis.getExpire(key)).isBetween(35L, 40L);
        invalid(LOGIN, "bad");
        assertThat(redis.hasKey(key)).isFalse();
        assertThat(output.getAll()).containsOnlyOnce("SMS_VERIFY error limit reached for LOGIN");
        invalid(LOGIN, received.get());
    }

    @Test
    void redisExpiryRejectsCorrectCode() throws Exception {
        service.send(LOGIN);
        redis.expire(onlyKey(), Duration.ofMillis(10));
        Thread.sleep(50);
        invalid(LOGIN, received.get());
    }

    @Test
    void resendInvalidatesOldCodeButWrongTryDoesNotConsumeNewCode() {
        service.send(LOGIN);
        String old = received.get();
        endCooldown();
        service.send(LOGIN);
        assertThat(received.get()).isNotEqualTo(old);
        invalid(LOGIN, old);
        assertThat(provider.verify(LOGIN, received.get())).isEqualTo(PHONE);
    }

    @Test
    void onlyOneConcurrentConsumptionSucceeds() throws Exception {
        service.send(LOGIN);
        var start = new CountDownLatch(1);
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var results = java.util.stream.IntStream.range(0, 24).mapToObj(i -> pool.submit(() -> {
                start.await();
                try {
                    provider.verify(LOGIN, received.get());
                    return 1;
                } catch (BusinessException rejected) {
                    assertThat(rejected.code()).isEqualTo(ErrorCode.INVALID_CREDENTIALS);
                    return 0;
                }
            })).toList();
            start.countDown();
            int successes = 0;
            for (var result : results) successes += result.get(5, TimeUnit.SECONDS);
            assertThat(successes).isOne();
        }
    }

    @Test
    void lateGatewayReturnCannotActivateSupersededCode() {
        doAnswer(call -> {
            String pending = call.getArgument(2);
            invalid(LOGIN, pending);
            endCooldown();
            service.send(LOGIN);
            return null;
        }).doAnswer(call -> {
            received.set(call.getArgument(2));
            return null;
        }).when(gateway).send(anyString(), any(), anyString());
        unavailable(() -> service.send(LOGIN));
        assertThat(provider.verify(LOGIN, received.get())).isEqualTo(PHONE);
    }

    @Test
    void gatewayFailureNeverActivatesOrExposesCode(CapturedOutput output) {
        doAnswer(call -> {
            received.set(call.getArgument(2));
            throw new IllegalStateException("gateway-raw-secret" + PHONE + received.get());
        }).when(gateway).send(anyString(), any(), anyString());
        unavailable(() -> service.send(LOGIN));
        invalid(LOGIN, received.get());
        assertThat(output.getAll()).contains("SMS verification dependency unavailable")
                .doesNotContain("gateway-raw-secret", PHONE, FLOW);
        assertThat(redis.opsForValue().get("iam:limit:sms:total")).isEqualTo("1");
    }

    @Test
    void malformedOrPersistentStateFailsClosed() {
        service.send(LOGIN);
        String key = onlyKey();
        redis.persist(key);
        unavailable(() -> provider.verify(LOGIN, received.get()));
        redis.opsForValue().set(key, "bad", Duration.ofMinutes(1));
        unavailable(() -> provider.verify(LOGIN, received.get()));
    }

    @Test
    void cooldownIsSharedAcrossFlowsAndPurposesAndDoesNotReplaceTheCode(CapturedOutput output) {
        service.send(LOGIN);
        var reset = new SmsContext(SmsPurpose.RESET_PASSWORD, "+86 138 0000 0000", SessionDigest.hash("reset"), null);
        for (int i = 0; i < 4; i++) {
            request("192.0.2.2");
            limited(reset, 55, 60);
        }
        assertThat(output.getAll()).contains("action=SMS_SEND rule=REPEATED_429")
                .doesNotContain(PHONE, FLOW, "192.0.2.2");
        assertThat(redis.keys("iam:alert:SMS_SEND:*:sent")).hasSize(3);
        assertThat(redis.keys("iam:limit:sms:*")).hasSize(5).allSatisfy(key -> {
            assertThat(key).doesNotContain(PHONE, "192.0.2.1", "192.0.2.2");
            assertThat(redis.opsForValue().get(key)).isEqualTo("1");
        });
        assertThat(provider.verify(LOGIN, received.get())).isEqualTo(PHONE);
    }

    @Test
    void phoneHourlyAndDailyWindowsCountOnlyAdmittedSends() {
        for (int hour = 0; hour < 2; hour++) {
            for (int i = 0; i < 5; i++) {
                service.send(LOGIN);
                endCooldown();
            }
            if (hour == 0) limited(LOGIN, 3590, 3600);
            redis.delete(redis.keys("iam:limit:sms:hour:*"));
        }
        limited(LOGIN, 86390, 86400);
        assertThat(redis.opsForValue().get("iam:limit:sms:total")).isEqualTo("10");
    }

    @Test
    void directPeerAndGlobalLimitsWorkAcrossPhonesAndFailClosedOnBadCounters() {
        service.send(LOGIN);
        String ip = redis.keys("iam:limit:sms:ip:*").iterator().next();
        redis.opsForValue().set(ip, "60", Duration.ofSeconds(200));
        var other = new SmsContext(SmsPurpose.LOGIN, "13800000001", FLOW, null);
        limited(other, 195, 200);
        request("192.0.2.3");
        service.send(other);
        var third = new SmsContext(SmsPurpose.LOGIN, "13800000002", FLOW, null);
        redis.opsForValue().set("iam:limit:sms:total", "1000", Duration.ofSeconds(100));
        limited(third, 95, 100);
        redis.opsForValue().set("iam:limit:sms:total", "broken");
        unavailable(() -> service.send(third));
        assertThat(redis.keys("iam:limit:sms:day:*")).hasSize(2);
        assertThat(redis.keys("iam:sms:code:*")).hasSize(2);
    }

    @Test
    void concurrentSendsReserveTheLastGlobalSlotOnlyOnce() throws Exception {
        redis.opsForValue().set("iam:limit:sms:total", "999", Duration.ofHours(1));
        var start = new CountDownLatch(1);
        try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
            var futures = java.util.stream.IntStream.range(1, 13).mapToObj(i -> pool.submit(() -> {
                request("192.0.2." + i);
                try {
                    start.await();
                    service.send(new SmsContext(SmsPurpose.LOGIN, Long.toString(13800000000L + i), FLOW, null));
                    return 1;
                } catch (BusinessException rejected) {
                    assertThat(rejected.code()).isEqualTo(ErrorCode.RATE_LIMITED);
                    return 0;
                } finally {
                    clearRequest();
                }
            })).toList();
            start.countDown();
            int successes = 0;
            for (var future : futures) successes += future.get(10, TimeUnit.SECONDS);
            assertThat(successes).isOne();
        }
        assertThat(redis.opsForValue().get("iam:limit:sms:total")).isEqualTo("1000");
        assertThat(redis.keys("iam:sms:code:*")).hasSize(1);
        verify(gateway).send(anyString(), any(), anyString());
    }

    @Test
    void auditStoresOnlyFixedPurposeResultAndErrorCodes() {
        var context = new SmsContext(SmsPurpose.ACCEPT_INVITATION, PHONE, FLOW, UUID.randomUUID());
        var request = ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes()).getRequest();
        String id = GlobalExceptionHandler.requestId(request).toString();
        service.send(context);
        limited(context, 55, 60);
        invalid(context, wrong(received.get()));
        provider.verify(context, received.get());
        var rows = jdbc.queryForList("""
                SELECT concat_ws('/',action,target,result,summary) FROM iam_audit_log WHERE request_id=?
                """, String.class, id);
        assertThat(rows).containsExactlyInAnyOrder(
                "SMS_SEND/ACCEPT_INVITATION/SUCCESS",
                "SMS_SEND/ACCEPT_INVITATION/FAILURE/RATE_LIMITED",
                "SMS_VERIFY/ACCEPT_INVITATION/SUCCESS",
                "SMS_VERIFY/ACCEPT_INVITATION/FAILURE/INVALID_CREDENTIALS");
    }

    private void limited(SmsContext context, long minimum, long maximum) {
        assertThatThrownBy(() -> service.send(context)).isInstanceOfSatisfying(BusinessException.class, failure -> {
            assertThat(failure.code()).isEqualTo(ErrorCode.RATE_LIMITED);
            assertThat(failure).extracting("retryAfter").isInstanceOfSatisfying(Long.class,
                    seconds -> assertThat(seconds).isBetween(minimum, maximum));
        });
    }

    private String onlyKey() {
        var keys = redis.keys("iam:sms:code:*");
        assertThat(keys).hasSize(1);
        return keys.iterator().next();
    }

    private static String wrong(String code) { return "000000".equals(code) ? "111111" : "000000"; }

    private void invalid(SmsContext context, String code) {
        assertThatThrownBy(() -> provider.verify(context, code))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_CREDENTIALS));
    }

    private void unavailable(Runnable action) {
        assertThatThrownBy(action::run).isInstanceOf(BusinessException.class)
                .hasMessage("AUTH_STATE_UNAVAILABLE").hasNoCause();
    }
}
