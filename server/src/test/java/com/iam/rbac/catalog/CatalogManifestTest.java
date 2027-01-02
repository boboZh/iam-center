package com.iam.rbac.catalog;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.common.BusinessException;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.*;

class CatalogManifestTest {
    private final ObjectMapper json = new ObjectMapper();

    private ObjectNode valid() {
        ObjectNode root = json.createObjectNode().put("version", 1);
        root.putArray("permissions").addObject().put("permission_code", "task.read")
                .put("name", "查看").put("module", "任务").put("scope_kind", "RESOURCE")
                .put("configurable", true).put("qualification", false).putArray("clients").add("WEB");
        root.putArray("templates").addObject().put("template_code", "STAFF").put("name", "店员")
                .put("scope_type", "SELF").putArray("permission_codes").add("task.read");
        return root;
    }

    private CatalogManifest parse(ObjectNode root) {
        return CatalogManifest.parse(new ByteArrayInputStream(root.toString().getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void rejectsDuplicateBusinessKeysAndAmbiguousReferences() {
        for (String field : new String[]{"permissions", "templates"}) {
            var root = valid();
            var rows = root.withArray(field);
            rows.add(((ObjectNode) rows.get(0)).deepCopy().put("name", "另一名称"));
            assertThatThrownBy(() -> parse(root)).isInstanceOf(BusinessException.class);
        }
        var duplicate = valid();
        ((ObjectNode) duplicate.path("templates").get(0)).withArray("permission_codes").add("task.read");
        assertThatThrownBy(() -> parse(duplicate)).isInstanceOf(BusinessException.class);
    }

    @Test
    void rejectsCoercionAndOutOfBoundsArraysAndVersions() {
        for (var input : java.util.List.of(valid().put("version", "1"), valid().put("version", 0),
                valid().put("version", 9_007_199_254_740_992L), valid().putNull("templates"))) {
            assertThatThrownBy(() -> parse(input)).isInstanceOf(BusinessException.class);
        }
        var full = valid();
        var permissions = full.withArray("permissions");
        for (int i = 1; i < 1000; i++) {
            permissions.add(((ObjectNode) permissions.get(0)).deepCopy().put("permission_code", "task.read" + i));
        }
        assertThat(parse(full).permissionCount).isEqualTo(1000);
        permissions.add(((ObjectNode) permissions.get(0)).deepCopy().put("permission_code", "task.more"));
        assertThatThrownBy(() -> parse(full)).isInstanceOf(BusinessException.class);
    }
}
