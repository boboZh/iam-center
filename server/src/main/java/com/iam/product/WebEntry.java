package com.iam.product;

import java.net.URI;
import java.util.ArrayList;

import com.iam.common.BrowserOrigin;

/** 产品目录保存和邀请接续共用同一套入口规则。 */
public record WebEntry(String clientId, String url) {
    public static boolean valid(String entry, Iterable<String> callbacks) {
        try {
            return validEntry(entry, callbacks);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private static boolean validEntry(String entry, Iterable<String> callbacks) {
        URI uri = URI.create(entry);
        String origin = BrowserOrigin.from(entry);
        if (origin == null || entry.contains("@") || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            return false;
        }
        String path = browserPath(uri);
        boolean sameOrigin = false;
        for (String url : callbacks) {
            if (!origin.equals(BrowserOrigin.from(url))) continue;
            sameOrigin = true;
            URI callback = URI.create(url);
            if (callback.getRawQuery() == null && path.equals(browserPath(callback))) return false;
        }
        return sameOrigin;
    }

    // 仅比较浏览器导航目标。保留重复斜线和编码的路径分隔符，不改动 OIDC 回调白名单原文。
    private static String browserPath(URI uri) {
        String path = URI.create(uri.toASCIIString()).getRawPath();
        if (path.isEmpty()) return "/";
        String[] segments = path.substring(1).split("/", -1);
        var result = new ArrayList<String>();
        for (int i = 0; i < segments.length; i++) {
            String segment = segments[i];
            String dots = segment.replace("%2e", ".").replace("%2E", ".");
            if (".".equals(dots) || "..".equals(dots)) {
                if ("..".equals(dots) && !result.isEmpty()) result.removeLast();
                if (i == segments.length - 1) result.add("");
            } else {
                result.add(segment);
            }
        }
        return "/" + String.join("/", result);
    }
}
