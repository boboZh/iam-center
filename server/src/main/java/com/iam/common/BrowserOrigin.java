package com.iam.common;

import java.net.URI;
import java.util.Locale;

import org.apache.tomcat.util.net.IPv6Utils;

/** 由可信 HTTPS 配置生成浏览器使用的 Origin。 */
public final class BrowserOrigin {
    private BrowserOrigin() {}

    public static String from(String issuer) {
        if (issuer.isBlank()) {
            return null;
        }
        URI uri = URI.create(issuer);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null) {
            return null;
        }
        // 浏览器序列化 Origin 时主机名小写，省略 HTTPS 默认端口和路径。
        int port = uri.getPort();
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (host.startsWith("[")) {
            // 浏览器不接受带接口区域标识的 IPv6 URL，不能去掉区域后扩大可信来源。
            if (host.contains("%")) {
                return null;
            }
            host = ipv6Host(host.substring(1, host.length() - 1));
        }
        return "https://" + host + (port == -1 || port == 443 ? "" : ":" + port);
    }

    private static String ipv6Host(String literal) {
        // URI 已校验字面量。浏览器把末尾的点分十进制也序列化为两个十六进制组。
        if (literal.contains(".")) {
            int tail = literal.lastIndexOf(':') + 1;
            String[] bytes = literal.substring(tail).split("\\.");
            int high = Integer.parseInt(bytes[0]) * 256 + Integer.parseInt(bytes[1]);
            int low = Integer.parseInt(bytes[2]) * 256 + Integer.parseInt(bytes[3]);
            literal = literal.substring(0, tail) + Integer.toHexString(high) + ":" + Integer.toHexString(low);
        }
        return "[" + IPv6Utils.canonize(literal) + "]";
    }
}
