package com.iam.auth;

import com.iam.common.BusinessException;
import com.iam.common.SessionDigest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.ActiveProfiles;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ActiveProfiles({"prod", "test"})
class SmsUnavailableIT extends WebAuthFixture {
    @Autowired SmsVerificationService service;
    @Autowired SmsPhoneVerifyProvider provider;

    @Test
    void missingChannelFailsClosedAndPasswordLoginStillWorks() throws Exception {
        tenant("MEMBER", 0);
        var context = new SmsContext(SmsPurpose.LOGIN, phone, SessionDigest.hash("flow"), null);
        assertThatThrownBy(() -> service.send(context)).isInstanceOf(BusinessException.class)
                .hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThatThrownBy(() -> provider.verify(context, "123456")).isInstanceOf(BusinessException.class)
                .hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(redis.keys("iam:sms:*")).isEmpty();
        assertThat(redis.keys("iam:limit:sms:*")).isEmpty();
        var login = login("business", phone, password);
        assertThat(login.statusCode()).isEqualTo(200);
        assertThat(login.body()).contains("CONTINUE");
    }
}
