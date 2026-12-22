package com.iam.client;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.web.util.UriComponentsBuilder;

record ClientConfiguration(List<String> redirects, String appId, String secretRef) {
    private static final Pattern SECRET_VALUE = Pattern.compile("(?i)[0-9a-f]{32}");

    static ClientConfiguration parse(JsonNode body, String type, int commonFields) {
        if ("WEB".equals(type) && body.size() == commonFields + 1 && body.has("redirect_uris")) {
            return new ClientConfiguration(uris(body.get("redirect_uris")), null, null);
        }
        if ("WECHAT_MINI".equals(type) && body.size() == commonFields + 2) {
            String appId = text(body, "wechat_app_id");
            String ref = text(body, "wechat_app_secret_ref");
            // 只接受引用，拒绝误粘贴的配置赋值行及夹带密钥的路径。
            if (ref.contains("=") || SECRET_VALUE.matcher(ref).find() || ref.matches("(?Us).*\\s.*")) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            return new ClientConfiguration(List.of(), appId, ref);
        }
        throw new BusinessException(ErrorCode.INVALID_REQUEST);
    }

    static String text(JsonNode body, String field) {
        String value = body.path(field).textValue();
        if (value == null || value.matches("(?U)\\s*") || value.indexOf(0) >= 0
                || !StandardCharsets.UTF_8.newEncoder().canEncode(value)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return value;
    }

    private static List<String> uris(JsonNode array) {
        if (!array.isArray() || array.isEmpty()) {
            throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
        }
        Set<String> values = new LinkedHashSet<>();
        int length = 0;
        for (JsonNode node : array) {
            String value = node.textValue();
            if (value == null || value.contains(",") || !values.add(value)) {
                throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
            }
            length += value.codePointCount(0, value.length()) + (values.size() > 1 ? 1 : 0);
            try {
                URI uri = new URI(value);
                // 与 SAS 授权响应一致，按已编码的地址检查，保留白名单原文。
                String response = UriComponentsBuilder.fromUriString(value)
                        .queryParam("code", "probe").queryParam("state", "probe")
                        .build(true).toUriString();
                String separator = uri.getRawQuery() == null ? "?" : "&";
                if (!response.equals(value + separator + "code=probe&state=probe")) {
                    throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
                }
                if (length > 1000 || !uri.isAbsolute() || uri.getRawFragment() != null
                        || !StandardCharsets.US_ASCII.newEncoder().canEncode(value)) {
                    throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
                }
            } catch (URISyntaxException | IllegalArgumentException ex) {
                throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
            }
        }
        return List.copyOf(values);
    }

    // 管理端更新必须保留 BootstrapMigration 引导时的 HTTPS 与端口限制。
    void validateAdminRedirects() {
        for (String value : redirects) {
            URI uri = URI.create(value);
            int port = uri.getPort();
            if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                    || port != -1 && (port < 1 || port > 65535)) {
                throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
            }
        }
    }

    void verify(JdbcRegisteredClientRepository repository, String id) {
        var client = repository.findById(id);
        if (client == null || !client.getRedirectUris().equals(Set.copyOf(redirects))) {
            throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
        }
    }
}
