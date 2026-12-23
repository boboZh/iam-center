package com.iam.auth;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.GlobalExceptionHandler;
import com.iam.support.AdjustableClock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(OutputCaptureExtension.class)
class LoginAlertsIT extends WebAuthFixture {
    private static final String ALERT = "action=LOGIN rule=REPEATED_429";
    @Autowired LoginFailures failures;
    @Autowired ConfigurableEnvironment environment;

    private String alertKey(String subject) {
        return "iam:alert:LOGIN:" + subject + ":REPEATED_429";
    }

    private void reject(List<String> subjects, AdjustableClock time) {
        new LoginAlerts(redis, time, new MockHttpServletRequest()).rejected(subjects);
    }

    @Test
    void rejectedLoginAndChangeRecordTheirStableReasonOnce() throws Exception {
        var wrong = login("business", phone, "incorrect");
        assertThat(wrong.statusCode()).isEqualTo(401);
        String cookie = portal.create(account, 1).cookie();
        redis.opsForValue().set("iam:limit:change-password:" + account, "10", Duration.ofMinutes(1));
        var limited = post("/api/auth/change-password", cookie, java.util.Map.of("old_password", "wrong", "new_password", "unused"));
        assertThat(limited.statusCode()).isEqualTo(429);
        for (var response : List.of(wrong, limited)) {
            var error = json.readTree(response.body());
            assertThat(jdbc.queryForObject("SELECT summary FROM iam_audit_log WHERE request_id=? AND result='FAILURE'",
                    String.class, error.get("request_id").asText())).isEqualTo(error.get("code").asText());
        }
    }

    @Test
    void passwordChangeAlertsOnThird429WithoutAffectingLogin(CapturedOutput output) throws Exception {
        String cookie = portal.create(account, 1).cookie();
        String event = "action=CHANGE_PASSWORD rule=REPEATED_429";
        redis.opsForValue().set("iam:limit:change-password:" + account, "10", Duration.ofMinutes(1));
        for (int i = 1; i <= 4; i++) {
            var response = post("/api/auth/change-password", cookie,
                    java.util.Map.of("old_password", "incorrect", "new_password", "unused"));
            assertThat(response.statusCode()).isEqualTo(429);
            assertThat(Long.parseLong(response.headers().firstValue("Retry-After").orElseThrow())).isPositive();
            if (i < 3) assertThat(output.getAll()).doesNotContain(event);
            if (i == 3) assertThat(output.getAll()).contains(event + " threshold=3 windowSeconds=300 request_id="
                    + json.readTree(response.body()).path("request_id").asText());
        }
        assertThat(output.getAll()).containsOnlyOnce(event).doesNotContain(ALERT, account.toString(), "incorrect", cookie);
    }

    @Test
    void realLoginAlertsOnThird429AndKeepsTheFailureLimitAndAudit(CapturedOutput output) throws Exception {
        for (int i = 0; i < 5; i++) {
            assertThat(login("business", phone, "wrong-password").statusCode()).isEqualTo(401);
        }
        assertThat(output.getAll()).doesNotContain(ALERT);
        for (int i = 1; i <= 4; i++) {
            var response = login("business", phone, "wrong-password");
            assertThat(response.statusCode()).isEqualTo(429);
            assertThat(Long.parseLong(response.headers().firstValue("Retry-After").orElseThrow())).isPositive();
            var error = json.readTree(response.body());
            assertThat(error.path("code").asText()).isEqualTo("RATE_LIMITED");
            String id = error.path("request_id").asText();
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM iam_audit_log
                    WHERE request_id=? AND action='LOGIN' AND result='FAILURE'
                    """, Integer.class, id)).isOne();
            if (i < 3) assertThat(output.getAll()).doesNotContain(ALERT);
            if (i == 3) assertThat(output.getAll()).contains("threshold=3 windowSeconds=300 request_id=" + id);
        }
        // 同一批请求分别达到账号和 IP 主体的阈值，各合并为一次告警。
        assertThat(output.getAll().split(ALERT, -1).length - 1).isEqualTo(2);
        assertThat(output.getAll()).doesNotContain(phone, password, "wrong-password", account.toString());
        String accountKey = failures.keys(account.toString(), "unused").getFirst();
        assertThat(redis.opsForValue().get(accountKey)).isEqualTo("5");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_sso_session WHERE account_id=?", Integer.class, account)).isZero();
    }

    @Test
    void sharedIpAndAccountsHaveIndependentWindows(CapturedOutput output) {
        var time = new AdjustableClock(clock.instant());
        String ip = UUID.randomUUID().toString();
        List<String> first = failures.keys(UUID.randomUUID().toString(), ip);
        for (int i = 0; i < 2; i++) reject(first, time);
        List<String> other = failures.keys(UUID.randomUUID().toString(), ip);
        reject(other, time);
        assertThat(output.getAll()).containsOnlyOnce(ALERT);
        assertThat(redis.hasKey(alertKey(first.getFirst()) + ":sent")).isFalse();
        assertThat(redis.hasKey(alertKey(other.getFirst()) + ":sent")).isFalse();
        assertThat(redis.hasKey(alertKey(first.get(1)) + ":sent")).isTrue();
        reject(first, time);
        assertThat(output.getAll().split(ALERT, -1).length - 1).isEqualTo(2);
    }

    @Test
    void duplicateRequestAndExactWindowBoundaryDoNotTriggerEarly(CapturedOutput output) {
        var time = new AdjustableClock(clock.instant());
        var subjects = List.of(failures.keys(account.toString(), "unused").getFirst());
        var request = new MockHttpServletRequest();
        var alerts = new LoginAlerts(redis, time, request);
        for (int i = 0; i < 3; i++) alerts.rejected(subjects);
        assertThat(output.getAll()).doesNotContain(ALERT);
        time.advance(Duration.ofSeconds(299));
        reject(subjects, time);
        time.advance(Duration.ofSeconds(1));
        reject(subjects, time);
        assertThat(output.getAll()).doesNotContain(ALERT);
        reject(subjects, time);
        assertThat(output.getAll()).containsOnlyOnce(ALERT);
    }

    @Test
    void mergingDoesNotExtendTheTenMinuteTtlAndAllowsTheNextAlert(CapturedOutput output) {
        var time = new AdjustableClock(clock.instant());
        var subjects = List.of(failures.keys(account.toString(), "unused").getFirst());
        for (int i = 0; i < 3; i++) reject(subjects, time);
        String key = alertKey(subjects.getFirst());
        assertThat(redis.getExpire(key)).isBetween(299L, 300L);
        assertThat(redis.getExpire(key + ":sent")).isBetween(599L, 600L);
        redis.expire(key + ":sent", Duration.ofSeconds(59));
        reject(subjects, time);
        assertThat(redis.getExpire(key + ":sent")).isBetween(58L, 59L);
        assertThat(output.getAll()).containsOnlyOnce(ALERT);
        // 等价模拟合并标记自然到期，不让集成测试等待十分钟。
        redis.delete(key + ":sent");
        reject(subjects, time);
        assertThat(output.getAll().split(ALERT, -1).length - 1).isEqualTo(2);
    }

    @Test
    void delayedEventsCannotReopenAnExpiredWindow(CapturedOutput output) {
        var time = new AdjustableClock(clock.instant());
        var subjects = List.of(failures.keys(account.toString(), "unused").getFirst());
        time.advance(Duration.ofSeconds(20));
        reject(subjects, time);
        time.advance(Duration.ofSeconds(-20));
        reject(subjects, time);
        time.advance(Duration.ofSeconds(320));
        reject(subjects, time);
        assertThat(output.getAll()).doesNotContain(ALERT);
        // 迟到的事件不应把右端从 320 秒倒退回 0 秒。
        time.advance(Duration.ofSeconds(-320));
        reject(subjects, time);
        time.advance(Duration.ofSeconds(320));
        reject(subjects, time);
        assertThat(output.getAll()).doesNotContain(ALERT);
        reject(subjects, time);
        assertThat(output.getAll()).containsOnlyOnce(ALERT);
    }

    @Test
    void alertFailurePreserves429RetryAndStillObservesTheOtherSubject(CapturedOutput output) {
        var time = new AdjustableClock(clock.instant());
        var request = new MockHttpServletRequest();
        var local = new LoginFailures(redis, environment, new LoginAlerts(redis, time, request), 1, 60, 300);
        var subjects = local.keys(account.toString(), UUID.randomUUID().toString());
        local.failed(subjects);
        redis.opsForValue().set(alertKey(subjects.getFirst()), "private-bad-alert-data");
        for (int i = 0; i < 3; i++) {
            // 每次请求有独立 ID；直接重建包内对象不影响 Redis 的原子状态。
            request = new MockHttpServletRequest();
            local = new LoginFailures(redis, environment, new LoginAlerts(redis, time, request), 1, 60, 300);
            var attempt = local;
            assertThatThrownBy(() -> attempt.check(subjects)).isInstanceOfSatisfying(BusinessException.class, error -> {
                assertThat(error.code().name()).isEqualTo("RATE_LIMITED");
            });
        }
        assertThat(output.getAll()).containsOnlyOnce(ALERT)
                .contains("request_id=" + GlobalExceptionHandler.requestId(request))
                .doesNotContain("private-bad-alert-data", account.toString());
        assertThat(redis.opsForValue().multiGet(subjects)).containsExactly("1", "1");
    }
}
