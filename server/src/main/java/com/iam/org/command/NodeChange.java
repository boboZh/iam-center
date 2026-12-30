package com.iam.org.command;

import java.io.IOException;
import java.io.InputStream;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;

/** 仅保留通过校验的标量。键存在且值为 null 表示清空，与未发送分开。 */
public final class NodeChange {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final Set<String> KINDS = Set.of("REGION", "AREA", "DEPARTMENT", "STORE");
    private static final Set<String> STAGES = Set.of("PREPARING", "RAMP_UP", "REGULAR");
    private static final Set<String> STATUS = Set.of("ACTIVE", "DISABLED", "ARCHIVED");
    private static final Set<String> STORE_FIELDS = Set.of("store_code", "address", "lifecycle_stage",
            "planned_opening_date", "actual_opening_date");

    private final Map<String, String> fields;

    private NodeChange(JsonNode body, boolean create) {
        if (body == null || !body.isObject() || body.isEmpty()) throw invalid();
        var values = new TreeMap<String, String>();
        body.fields().forEachRemaining(entry -> {
            String key = entry.getKey();
            JsonNode value = entry.getValue();
            String raw = value.textValue();
            if (!value.isTextual() && !value.isNull()) throw invalid();
            String checked = switch (key) {
                case "name" -> text(raw, 100);
                case "kind" -> choice(raw, KINDS);
                case "store_code" -> text(raw, 64).replaceAll("(?U)^\\s+|\\s+$", "");
                case "lifecycle_stage" -> choice(raw, STAGES);
                case "status" -> choice(raw, STATUS);
                case "address" -> raw == null ? null : text(raw, 500);
                case "planned_opening_date", "actual_opening_date" -> raw == null ? null : date(raw);
                case "parent_id" -> id(raw).toString();
                default -> throw invalid();
            };
            values.put(key, checked);
        });
        fields = Collections.unmodifiableMap(values);
        if (create) {
            if (!fields.keySet().containsAll(Set.of("kind", "name", "parent_id")) || has("status")) throw invalid();
            checkKind(value("kind"));
            if ("STORE".equals(value("kind")) && (!has("store_code") || !has("lifecycle_stage"))) throw invalid();
        } else if (has("kind") || (has("status") || has("parent_id")) && fields.size() != 1) {
            throw invalid();
        }
    }

    public static NodeChange parse(InputStream body, boolean create) {
        try (var reader = InternalJson.utf8Body(body)) {
            return new NodeChange(JSON.readTree(reader), create);
        } catch (IOException invalidBody) {
            throw invalid();
        }
    }

    public static NodeChange edit(JsonNode change) {
        return new NodeChange(change, false);
    }

    public String action() {
        if (has("kind")) return "org.create";
        if (has("parent_id")) return "org.move";
        if (has("status")) return "org.status";
        return "org.update";
    }

    void checkKind(String kind) {
        if (!"STORE".equals(kind) && !Collections.disjoint(fields.keySet(), STORE_FIELDS)) throw invalid();
    }

    boolean sameStructure(NodeTree.Node node) {
        return has("parent_id") && parent().equals(node.parent())
                || has("status") && value("status").equals(node.status());
    }

    boolean has(String key) { return fields.containsKey(key); }
    String value(String key) { return fields.get(key); }
    String merge(String key, String previous) { return fields.getOrDefault(key, previous); }
    UUID parent() { return id(value("parent_id")); }

    byte[] canonical(String context, Long policy) {
        try {
            return JSON.writeValueAsBytes(new Object[]{context, policy, fields});
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    public static UUID id(String raw) {
        UUID id = InternalJson.parseId(raw);
        if (id == null) throw invalid();
        return id;
    }

    private static String text(String value, int max) {
        if (value == null || value.codePointCount(0, value.length()) > max || value.indexOf(0) >= 0
                || value.codePoints().anyMatch(c -> c >= 0xd800 && c <= 0xdfff)
                || value.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c == 0x85)) {
            throw invalid();
        }
        return value;
    }

    private static String choice(String value, Set<String> allowed) {
        if (value == null || !allowed.contains(value)) throw invalid();
        return value;
    }

    private static String date(String raw) {
        if (!raw.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}") || raw.startsWith("0000")) throw invalid();
        try {
            return LocalDate.parse(raw).toString();
        } catch (DateTimeParseException malformed) {
            throw invalid();
        }
    }

    public static BusinessException invalid() {
        return new BusinessException(ErrorCode.INVALID_REQUEST);
    }
}
