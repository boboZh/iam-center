package com.iam.auth;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SmsContextTest {
    private static final String FLOW = SessionDigest.hash("portal-session");
    private static final String PHONE = "13800000000";

    @ParameterizedTest
    @EnumSource(SmsPurpose.class)
    void bindsOnlyTheExpectedFields(SmsPurpose purpose) {
        UUID invitation = purpose == SmsPurpose.ACCEPT_INVITATION ? UUID.randomUUID() : null;
        var context = new SmsContext(purpose, " +86 138 0000 0000 ", FLOW, invitation);
        assertThat(context).isEqualTo(new SmsContext(purpose, PHONE, FLOW, invitation))
                .isNotEqualTo(new SmsContext(purpose, "13800000001", FLOW, invitation))
                .isNotEqualTo(new SmsContext(purpose, PHONE, SessionDigest.hash("another"), invitation));
        assertThat(context.toString()).isEqualTo("SmsContext[REDACTED]");
        invalid(purpose, PHONE, FLOW, invitation == null ? UUID.randomUUID() : null);
    }

    @Test
    void separatesPurposesAndInvitations() {
        assertThat(new SmsContext(SmsPurpose.LOGIN, PHONE, FLOW, null))
                .isNotEqualTo(new SmsContext(SmsPurpose.RESET_PASSWORD, PHONE, FLOW, null));
        assertThat(new SmsContext(SmsPurpose.ACCEPT_INVITATION, PHONE, FLOW, UUID.randomUUID()))
                .isNotEqualTo(new SmsContext(SmsPurpose.ACCEPT_INVITATION, PHONE, FLOW, UUID.randomUUID()));
    }

    @Test
    void rejectsInvalidPhoneMissingPurposeAndRawOrMissingFlow() {
        invalid(null, PHONE, FLOW, null);
        invalid(SmsPurpose.LOGIN, "123", FLOW, null);
        invalid(SmsPurpose.LOGIN, PHONE, null, null);
        invalid(SmsPurpose.LOGIN, PHONE, "portal-session", null);
    }

    private static void invalid(SmsPurpose purpose, String phone, String flow, UUID id) {
        assertThatThrownBy(() -> new SmsContext(purpose, phone, flow, id))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
    }
}
