package com.iam.auth;

import com.aliyun.dysmsapi20170525.Client;
import com.aliyun.teaopenapi.models.Config;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.util.StringUtils;

@Configuration(proxyBeanMethods = false)
@Profile("!local & !dev & !test")
@Conditional(AliyunSmsConfiguration.Enabled.class)
class AliyunSmsConfiguration {
    private static final String ENDPOINT = "dysmsapi.aliyuncs.com";

    // 配置不全时不注册网关，沿用短信不可用的 503 处理，密码登录仍可用。
    static final class Enabled implements Condition {
        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            Environment env = context.getEnvironment();
            return "true".equalsIgnoreCase(env.getProperty("IAM_SMS_ALIYUN_ENABLED"))
                    && ENDPOINT.equals(env.getProperty("IAM_SMS_ALIYUN_ENDPOINT"))
                    && StringUtils.hasText(env.getProperty("IAM_SMS_ALIYUN_ACCESS_KEY_ID"))
                    && StringUtils.hasText(env.getProperty("IAM_SMS_ALIYUN_ACCESS_KEY_SECRET"))
                    && StringUtils.hasText(env.getProperty("IAM_SMS_ALIYUN_SIGN_NAME"))
                    && env.getProperty("IAM_SMS_ALIYUN_TEMPLATE_CODE", "").matches("SMS_[0-9]+");
        }
    }

    @Bean
    Client aliyunSmsClient(Environment env) throws Exception {
        return new AliyunSmsClient(new Config()
                .setEndpoint(ENDPOINT)
                .setProtocol("HTTPS")
                .setAccessKeyId(env.getRequiredProperty("IAM_SMS_ALIYUN_ACCESS_KEY_ID"))
                .setAccessKeySecret(env.getRequiredProperty("IAM_SMS_ALIYUN_ACCESS_KEY_SECRET"))
                .setConnectTimeout(2000)
                .setReadTimeout(3000)
                .setCallTimeout(5000));
    }

    @Bean
    AliyunSmsGateway aliyunSmsGateway(Client client, Environment env) {
        return new AliyunSmsGateway(client, env.getRequiredProperty("IAM_SMS_ALIYUN_SIGN_NAME"),
                env.getRequiredProperty("IAM_SMS_ALIYUN_TEMPLATE_CODE"));
    }
}
