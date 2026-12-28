package com.iam.tenant;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.security.web.util.matcher.IpAddressMatcher;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

@Component
@EnableConfigurationProperties(MemberServiceIdentity.Settings.class)
final class MemberServiceIdentity {
    @ConfigurationProperties("iam.internal")
    record Settings(@DefaultValue List<Registration> services) {}

    record Registration(String serviceId, String productCode, String certificateSha256, List<String> sources) {}

    record Caller(String serviceId, String productCode, List<IpAddressMatcher> sources) {
        void requireWechatWorker() {
            if (!"store-worker".equals(serviceId)) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        }

        void checkSource(HttpServletRequest request) {
            if (sources.stream().noneMatch(source -> source.matches(request))) {
                throw new BusinessException(ErrorCode.ACCESS_DENIED);
            }
        }
    }

    private final Clock clock;
    private final Map<String, Caller> certificates = new HashMap<>();

    MemberServiceIdentity(Settings settings, Clock clock) {
        this.clock = clock;
        Map<String, String> products = new HashMap<>();
        for (var entry : settings.services()) {
            String service = entry.serviceId();
            String product = entry.productCode();
            String fingerprint = entry.certificateSha256();
            Assert.isTrue(service != null && service.matches("[a-zA-Z0-9_.-]{1,64}"), "Invalid service ID");
            Assert.isTrue(product != null && product.matches("[A-Z][A-Z0-9_]{0,31}") && !product.equals("IAM_ADMIN"),
                    "Invalid service product");
            Assert.isTrue(product.equals(products.computeIfAbsent(service, key -> product)), "Ambiguous service product");
            Assert.isTrue(fingerprint != null && fingerprint.matches("[0-9a-f]{64}"), "Invalid certificate fingerprint");
            Assert.notEmpty(entry.sources(), "Missing service allowlist");
            var sources = entry.sources().stream().map(IpAddressMatcher::new).toList();
            Assert.isNull(certificates.put(fingerprint, new Caller(service, product, sources)), "Duplicate certificate");
        }
    }

    Caller authenticate(HttpServletRequest request) {
        // 仅接受 TLS 连接器在校验证书链后提供的证书，绝不从转发头取身份。
        if (request.isSecure() && request.getAttribute("jakarta.servlet.request.X509Certificate")
                instanceof X509Certificate[] chain && chain.length > 0) {
            try {
                for (var certificate : chain) {
                    certificate.checkValidity(Date.from(clock.instant()));
                }
                var digest = MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded());
                Caller caller = certificates.get(HexFormat.of().formatHex(digest));
                if (caller != null) {
                    return caller;
                }
            } catch (GeneralSecurityException ignored) {
                // 不输出证书内容或异常详情。
            }
        }
        throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
    }
}
