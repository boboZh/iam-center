package com.iam.auth;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ActiveProfiles("test")
class MockSmsGatewayIT extends ContainerIntegrationTest {
    @Autowired SmsVerificationService service;
    @Autowired SmsPhoneVerifyProvider provider;
    @Autowired MockSmsGateway gateway;

    @BeforeEach
    void request() {
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest()));
    }

    @AfterEach
    void clear() {
        RequestContextHolder.resetRequestAttributes();
    }

    @ParameterizedTest
    @EnumSource(SmsPurpose.class)
    void mockDeliveryAndConsumption(SmsPurpose purpose) {
        String phone = "1380000000" + purpose.ordinal();
        var context = new SmsContext(purpose, phone, SessionDigest.hash("flow"),
                purpose == SmsPurpose.ACCEPT_INVITATION ? UUID.randomUUID() : null);
        service.send(context);
        String delivered = gateway.take(phone, purpose);
        assertThat(delivered).matches("[0-9]{6}");
        assertThat(provider.verify(context, delivered)).isEqualTo(phone);
        assertThatThrownBy(() -> provider.verify(context, delivered))
                .isInstanceOfSatisfying(BusinessException.class,
                        failure -> assertThat(failure.code()).isEqualTo(ErrorCode.INVALID_CREDENTIALS));
    }
}
