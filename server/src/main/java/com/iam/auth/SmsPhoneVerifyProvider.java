package com.iam.auth;

import com.iam.identity.PhoneVerifyProvider;
import org.springframework.stereotype.Component;

@Component
final class SmsPhoneVerifyProvider implements PhoneVerifyProvider<SmsContext> {
    private final SmsVerificationService service;

    SmsPhoneVerifyProvider(SmsVerificationService service) {
        this.service = service;
    }

    @Override public Method method() { return Method.SMS_CODE; }

    @Override
    public String verify(SmsContext context, String code) {
        service.consume(context, code);
        return context.phone();
    }
}
