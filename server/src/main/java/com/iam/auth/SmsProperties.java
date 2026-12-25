package com.iam.auth;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

@Component
record SmsProperties(@Value("${iam.sms.ttl-seconds:300}") int ttlSeconds,
                     @Value("${iam.sms.max-errors:5}") int maxErrors,
                     @Value("${iam.sms.resend-seconds:60}") int resendSeconds,
                     @Value("${iam.sms.phone-per-hour:5}") int phonePerHour,
                     @Value("${iam.sms.phone-per-day:10}") int phonePerDay,
                     @Value("${iam.sms.ip-per-hour:60}") int ipPerHour,
                     @Value("${iam.sms.total-per-hour:1000}") int totalPerHour) {
    SmsProperties {
        Assert.isTrue(ttlSeconds > 0 && maxErrors > 0 && resendSeconds > 0
                && phonePerHour > 0 && phonePerDay > 0 && ipPerHour > 0 && totalPerHour > 0,
                "短信有效期、发送间隔及各项上限须为正数");
    }
}
