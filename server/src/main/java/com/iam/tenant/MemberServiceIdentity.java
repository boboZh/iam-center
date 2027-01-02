package com.iam.tenant;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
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
    record Settings(@DefaultValue List<Registration> services, @DefaultValue List<Registration> publishers,
                    @DefaultValue List<Registration> directories, @DefaultValue Map<String,Policy> runtime) {
        @org.springframework.boot.context.properties.bind.ConstructorBinding
        Settings {}
        Settings(List<Registration> services, List<Registration> publishers) {
            this(services, publishers, List.of(), Map.of());
        }
    }
    record Policy(@DefaultValue Set<String> operations, @DefaultValue Set<String> jobPurposes) {}
    record Runtime(Caller caller, String operation, java.util.UUID tenant, Set<String> jobs) {}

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
    private final Map<String, Caller> directories = new HashMap<>();
    private final Map<String, Policy> policies;
    private final Map<String, Caller> certificates = new HashMap<>();
    private final Map<String, Caller> publishers = new HashMap<>();

    MemberServiceIdentity(Settings settings, Clock clock) {
        this.clock = clock;
        register(settings.services(), certificates);
        register(settings.publishers(), publishers);
        register(settings.directories(), directories);
        policies = Map.copyOf(settings.runtime());
        for (var policy : policies.values()) {
            Assert.isTrue(RuntimeController.OPERATIONS.containsAll(policy.operations())
                    && !policy.operations().contains("directory"), "Invalid runtime operations");
            Assert.isTrue(policy.jobPurposes().stream().allMatch(v -> v.matches("[A-Z][A-Z0-9_]{0,31}")),
                    "Invalid job purposes");
        }
        Assert.isTrue(java.util.Collections.disjoint(directories.keySet(), certificates.keySet())
                && java.util.Collections.disjoint(directories.keySet(), publishers.keySet()),
                "Directory certificates must be dedicated");
        Assert.isTrue(java.util.Collections.disjoint(certificates.keySet(), publishers.keySet()),
                "Publication and runtime certificates must be distinct");
    }

    private static void register(List<Registration> entries, Map<String, Caller> target) {
        Map<String, String> products = new HashMap<>();
        for (var entry : entries) {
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
            Assert.isNull(target.put(fingerprint, new Caller(service, product, sources)), "Duplicate certificate");
        }
    }

    Caller authenticate(HttpServletRequest request) {
        return authenticate(request, certificates, ErrorCode.INVALID_CREDENTIALS);
    }

    Caller runtime(HttpServletRequest request, String action) {
        return authenticate(request, action.equals("directory") ? directories : certificates, ErrorCode.ACCESS_DENIED);
    }

    Runtime authorize(Caller caller, String action, java.util.UUID tenant) {
        if (action.equals("directory")) return new Runtime(caller,action,tenant,Set.of());
        var policy = policies.get(caller.serviceId());
        if (policy == null || !policy.operations().contains(action)) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return new Runtime(caller,action,tenant,policy.jobPurposes());
    }

    Caller publisher(HttpServletRequest request) {
        return authenticate(request, publishers, ErrorCode.ACCESS_DENIED);
    }

    private Caller authenticate(HttpServletRequest request, Map<String, Caller> allowed, ErrorCode failure) {
        // 仅接受 TLS 连接器在校验证书链后提供的证书，绝不从转发头取身份。
        if (request.isSecure() && request.getAttribute("jakarta.servlet.request.X509Certificate")
                instanceof X509Certificate[] chain && chain.length > 0) {
            try {
                for (var certificate : chain) {
                    certificate.checkValidity(Date.from(clock.instant()));
                }
                var digest = MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded());
                Caller caller = allowed.get(HexFormat.of().formatHex(digest));
                if (caller != null) {
                    return caller;
                }
            } catch (GeneralSecurityException ignored) {
                // 不输出证书内容或异常详情。
            }
        }
        throw new BusinessException(failure);
    }
}
