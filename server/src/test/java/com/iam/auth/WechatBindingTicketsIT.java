package com.iam.auth;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import com.iam.auth.WechatBindingTickets.Context;
import com.iam.auth.WechatRegistrations.Mapping;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.WechatIdentities;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.*;

class WechatBindingTicketsIT extends ContainerIntegrationTest {
    @Autowired WechatBindingTickets tickets;
    @Autowired WechatIdentities identities;
    @Autowired StringRedisTemplate redis;
    @Autowired JdbcTemplate jdbc;
    private final Context context = new Context(new Mapping("client", "registered", UUID.randomUUID(),
            "FORM", "wx-app", "credential-fingerprint"), "wx-openid");

    @Test
    void resolvesOnlyExactAppAndOpenid() {
        var account = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                VALUES ('13800138000','test','用户','PERSONAL') RETURNING account_id
                """, UUID.class);
        jdbc.update("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid,unionid)
                VALUES (?,'WECHAT_MINI','wx-app','wx-openid','ignored')
                """, account);
        assertThat(identities.binding("wx-app", "wx-openid")).map(WechatIdentities.Binding::account).contains(account);
        assertThat(identities.binding("other", "wx-openid")).isEmpty();
        assertThat(identities.binding("wx-app", "ignored")).isEmpty();
    }

    @Test
    void hashedKeyTtlAndAtomicConsumption() {
        var ticket = tickets.issue(context);
        var key = "iam:wechat:binding:" + SessionDigest.hash(ticket);
        assertThat(redis.getExpire(key)).isBetween(295L, 300L);
        assertThat(redis.opsForValue().get(key)).contains("wx-openid", "FORM", "client", "wx-app")
                .doesNotContain(ticket);
        assertThat(context.toString()).doesNotContain("wx-openid");
        var first = CompletableFuture.supplyAsync(() -> attempt(ticket));
        var second = CompletableFuture.supplyAsync(() -> attempt(ticket));
        assertThat(first.join() + second.join()).isEqualTo(1);
        assertThat(redis.hasKey(key)).isFalse();
        assertThat(attempt(ticket)).isZero();
    }

    @Test
    void expiredOrUnboundedTicketFailsClosed() {
        var ticket = tickets.issue(context);
        var key = "iam:wechat:binding:" + SessionDigest.hash(ticket);
        redis.persist(key);
        assertThat(attempt(ticket)).isZero();
        redis.expire(key, Duration.ZERO);
        assertThat(attempt(ticket)).isZero();
        assertThat(tickets.issue(context)).isNotEqualTo(ticket);
    }

    private int attempt(String ticket) {
        try {
            assertThat(tickets.consume(ticket)).isEqualTo(context);
            return 1;
        } catch (BusinessException failure) {
            assertThat(failure.code()).isEqualTo(ErrorCode.INVALID_CREDENTIALS);
            return 0;
        }
    }
}
