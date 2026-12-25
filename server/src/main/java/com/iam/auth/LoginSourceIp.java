package com.iam.auth;

import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import io.netty.util.NetUtil;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** 用于登录和短信发送限流。白名单内的单层 Nginx 必须以 $remote_addr 覆盖 X-Real-IP。 */
@Component
final class LoginSourceIp {
    private final Set<String> trustedProxies;

    LoginSourceIp(@Value("${iam.login.trusted-proxies:${IAM_LOGIN_TRUSTED_PROXIES:}}") String configured) {
        var proxies = new HashSet<String>();
        if (!configured.isBlank()) {
            for (String item : configured.split(",", -1)) {
                String ip = literal(item.trim());
                if (ip == null) {
                    throw new IllegalArgumentException("iam.login.trusted-proxies 必须是逗号分隔的 IP 地址");
                }
                proxies.add(ip);
            }
        }
        trustedProxies = Set.copyOf(proxies);
    }

    String resolve(HttpServletRequest request) {
        String peer = literal(request.getRemoteAddr());
        if (peer == null) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        if (!trustedProxies.contains(peer)) return peer;

        var headers = request.getHeaders("X-Real-IP");
        if (headers == null || !headers.hasMoreElements()) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        String client = literal(headers.nextElement());
        if (client == null || headers.hasMoreElements()) throw new BusinessException(ErrorCode.INVALID_REQUEST);
        return client;
    }

    private static String literal(String value) {
        // Netty 仅解析字面量。排除 URL 方括号、IPv6 区域标识和带前导零的 IPv4。
        if (value == null || value.isEmpty() || value.length() > 45 || value.startsWith("[") || value.contains("%")) {
            return null;
        }
        if (value.contains(".")) {
            int tail = value.lastIndexOf(':') + 1;
            String dotted = value.substring(tail);
            byte[] ipv4 = NetUtil.createByteArrayFromIpAddressString(dotted);
            if (ipv4 == null || !dotted.equals(NetUtil.bytesToIpAddress(ipv4))) return null;
            if (tail == 0) return dotted;
            // 与 PortalSession 一样，混合写法的末尾四字节要按两个 IPv6 分组处理。
            var hex = HexFormat.of();
            value = value.substring(0, tail) + hex.formatHex(ipv4, 0, 2) + ":" + hex.formatHex(ipv4, 2, 4);
        }
        byte[] bytes = NetUtil.createByteArrayFromIpAddressString(value);
        return bytes == null ? null : NetUtil.bytesToIpAddress(bytes);
    }
}
