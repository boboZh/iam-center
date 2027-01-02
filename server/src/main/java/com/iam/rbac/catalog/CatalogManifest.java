package com.iam.rbac.catalog;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.Set;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;

/** 校验封闭结构并按业务键排序，避免 JSON 属性和集合顺序影响重试。 */
public final class CatalogManifest {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Set<String> CLIENTS = Set.of("WEB", "WECHAT_MINI", "SERVER");
    private static final Set<String> KINDS = Set.of("TENANT", "REGION", "STORE", "RESOURCE");
    private static final Set<String> SCOPES = Set.of("TENANT", "ORG_SUBTREE", "ASSIGNED_STORES", "OWN_STORES", "SELF");

    final long version;
    final String content;
    final int permissionCount;
    final int templateCount;

    private CatalogManifest(long version, ObjectNode result) {
        this.version = version;
        this.content = result.toString();
        permissionCount = result.get("permissions").size();
        templateCount = result.get("templates").size();
    }

    public static CatalogManifest parse(InputStream stream) {
        JsonNode root;
        try (var reader = InternalJson.utf8Body(stream)) {
            root = JSON.readTree(reader);
        } catch (IOException failure) {
            throw invalid();
        }
        JsonNode version = root.path("version");
        if (!root.isObject() || root.size() != 3 || !version.isIntegralNumber() || !version.canConvertToLong()
                || version.longValue() < 1 || version.longValue() > 9_007_199_254_740_991L) throw invalid();

        ObjectNode result = JSON.createObjectNode().put("version", version.longValue());
        var kinds = new HashMap<String, String>();
        var permissions = new TreeMap<String, ObjectNode>();
        for (var row : array(root.path("permissions"), 1, 1000)) {
            String code = text(row.path("permission_code"), 100);
            String kind = text(row.path("scope_kind"), 10);
            if (row.size() != 7 || !code.matches("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+")
                    || !KINDS.contains(kind) || kinds.put(code, kind) != null
                    || !row.path("qualification").isBoolean() || !row.path("configurable").isBoolean()) throw invalid();
            var permission = JSON.createObjectNode().put("permission_code", code)
                    .put("name", text(row.path("name"), 100)).put("module", text(row.path("module"), 100))
                    .put("scope_kind", kind).put("qualification", row.get("qualification").booleanValue())
                    .put("configurable", row.get("configurable").booleanValue());
            permission.set("clients", unique(row.path("clients"), 3, CLIENTS));
            permissions.put(code, permission);
        }
        result.putArray("permissions").addAll(permissions.values());
        var templates = new TreeMap<String, ObjectNode>();
        for (var row : array(root.path("templates"), 0, 100)) {
            String code = text(row.path("template_code"), 64);
            String scope = text(row.path("scope_type"), 20);
            if (row.size() != 4 || templates.containsKey(code) || !SCOPES.contains(scope)) throw invalid();
            var codes = unique(row.path("permission_codes"), 1000, kinds.keySet());
            for (var item : codes) {
                if (!compatible(kinds.get(item.textValue()), scope)) throw invalid();
            }
            var template = JSON.createObjectNode().put("template_code", code)
                    .put("name", text(row.path("name"), 100)).put("scope_type", scope);
            template.set("permission_codes", codes);
            templates.put(code, template);
        }
        result.putArray("templates").addAll(templates.values());
        return new CatalogManifest(version.longValue(), result);
    }

    public static boolean compatible(String kind, String scope) {
        return switch (kind) {
            case "TENANT" -> scope.equals("TENANT");
            case "REGION" -> scope.equals("TENANT") || scope.equals("ORG_SUBTREE");
            case "STORE", "RESOURCE" -> SCOPES.contains(scope);
            default -> false;
        };
    }

    private static JsonNode array(JsonNode node, int min, int max) {
        if (!node.isArray() || node.size() < min || node.size() > max) throw invalid();
        return node;
    }

    private static ArrayNode unique(JsonNode node, int max, Set<String> allowed) {
        var values = new TreeSet<String>();
        for (var item : array(node, 1, max)) {
            if (!item.isTextual() || !allowed.contains(item.textValue()) || !values.add(item.textValue())) throw invalid();
        }
        var sorted = JSON.createArrayNode();
        values.forEach(sorted::add);
        return sorted;
    }

    private static String text(JsonNode node, int max) {
        String s = node.textValue();
        if (s == null || s.codePointCount(0, s.length()) > max || s.matches("(?U)\\s*")
                || s.indexOf(0) >= 0 || !StandardCharsets.UTF_8.newEncoder().canEncode(s)) throw invalid();
        return s;
    }

    private static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_REQUEST);
    }
}
