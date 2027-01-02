package com.iam.rbac.management;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.org.affiliation.Affiliations;

import static com.iam.org.command.NodeChange.id;
import static com.iam.org.command.NodeChange.invalid;

/** 预览和提交共用解析器。集合按业务键排序，幂等摘要不依赖客户端的排列顺序。 */
public final class Changes {
    private Changes() {}

    public sealed interface Change permits Create, Edit, Domain, Delegation, GrantCreate, Nodes, Revoke {}
    public record Create(String name, List<Domain> domains) implements Change {}
    public record Edit(String name, String status) implements Change {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Domain(UUID productId, String scopeType, Set<String> permissionCodes, UUID templateId) implements Change {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Key(UUID roleId, UUID productId) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Delegation(List<Key> assignableRoles) implements Change {}
    public record GrantCreate(Key key, Nodes nodes) implements Change {}
    public record Nodes(Set<UUID> use, Set<UUID> assign) implements Change {}
    public record Revoke() implements Change {}

    public static Create create(JsonNode input) {
        var rows = input.path("domains");
        if (input.size() != 2 || !rows.isArray() || rows.isEmpty() || rows.size() > 100) throw invalid();
        var domains = new ArrayList<Domain>();
        var products = new HashSet<UUID>();
        for (var item : rows) {
            Domain domain = domain(item);
            if (domain.permissionCodes().isEmpty() || !products.add(domain.productId())) throw invalid();
            domains.add(domain);
        }
        domains.sort(Comparator.comparing(Domain::productId));
        return new Create(name(input), List.copyOf(domains));
    }

    public static Edit edit(JsonNode input) {
        if (!input.isObject() || input.isEmpty()) throw invalid();
        String name = input.has("name") ? name(input) : null;
        String status = input.path("status").textValue();
        if (status != null && !status.equals("ACTIVE") && !status.equals("DISABLED")) throw invalid();
        if (input.size() != (name == null ? 0 : 1) + (status == null ? 0 : 1)) throw invalid();
        return new Edit(name, status);
    }

    public static Domain domain(JsonNode input) {
        UUID product = id(input.path("product_id").textValue());
        UUID template = input.has("template_id") ? id(input.get("template_id").textValue()) : null;
        var scope = input.path("scope_type").asText();
        var permissions = input.path("permission_codes");
        if (input.size() != (template == null ? 3 : 4) || !permissions.isArray() || permissions.size() > 1000
                || !Set.of("TENANT","ORG_SUBTREE","OWN_STORES","ASSIGNED_STORES","SELF").contains(scope)) throw invalid();
        var codes = new TreeSet<String>();
        for (var item : permissions) {
            String code = item.textValue();
            if (code == null || code.length() > 100 || !code.matches("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+")
                    || !codes.add(code)) throw invalid();
        }
        return new Domain(product, scope, java.util.Collections.unmodifiableSortedSet(codes), template);
    }

    public static Delegation delegation(JsonNode input) {
        var targets = input.path("assignable_roles");
        if (input.size() != 1 || !targets.isArray() || targets.size() > 200) throw invalid();
        var keys = new TreeSet<>(Comparator.comparing(Key::productId).thenComparing(Key::roleId));
        for (var row : targets) {
            if (row.size() != 2 || !keys.add(key(row))) throw invalid();
        }
        return new Delegation(List.copyOf(keys));
    }

    public static GrantCreate grant(JsonNode input) {
        return new GrantCreate(key(input), nodes(input, true));
    }

    public static Nodes nodes(JsonNode input, boolean create) {
        boolean assign = input.has("assign_node_ids");
        if (input.size() != (create ? 3 : 1) + (assign ? 1 : 0)) throw invalid();
        return new Nodes(Affiliations.ids(input.path("use_node_ids")),
                assign ? Affiliations.ids(input.get("assign_node_ids")) : null);
    }

    public static Change preview(String kind, JsonNode input) {
        return switch (kind) {
            case "ROLE_STATUS" -> {
                if (!input.has("status") || input.size() != 1) throw invalid();
                yield edit(input);
            }
            case "ROLE_DOMAIN" -> domain(input);
            case "DELEGATION" -> delegation(input);
            case "GRANT_CREATE" -> grant(input);
            case "GRANT_UPDATE" -> nodes(input, false);
            case "GRANT_REVOKE" -> {
                if (input.size() != 1 || !input.path("revoke").isBoolean() || !input.get("revoke").booleanValue()) throw invalid();
                yield new Revoke();
            }
            default -> throw invalid();
        };
    }

    private static Key key(JsonNode input) {
        return new Key(id(input.path("role_id").textValue()), id(input.path("product_id").textValue()));
    }

    private static String name(JsonNode input) {
        String value = input.path("name").textValue();
        if (value == null || value.codePointCount(0, value.length()) > 100 || value.matches("(?U)\\s*")
                || value.indexOf(0) >= 0 || !java.nio.charset.StandardCharsets.UTF_8.newEncoder().canEncode(value)) throw invalid();
        return value.replaceAll("(?U)^\\s+|\\s+$", "");
    }
}
