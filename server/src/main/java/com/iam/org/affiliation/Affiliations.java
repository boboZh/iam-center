package com.iam.org.affiliation;

import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.org.command.NodeChange;

import static com.iam.org.command.NodeChange.invalid;

public record Affiliations(@JsonProperty("belong_node_ids") Set<UUID> belong,
                           @JsonProperty("manage_node_ids") Set<UUID> manage) {
    public Affiliations {
        belong = checked(belong);
        manage = checked(manage);
    }

    public static Affiliations parse(JsonNode body) {
        if (body == null || !body.isObject() || body.size() != 2) throw invalid();
        return new Affiliations(ids(body.path("belong_node_ids")), ids(body.path("manage_node_ids")));
    }

    private static Set<UUID> ids(JsonNode values) {
        if (!values.isArray() || values.size() > 200) throw invalid();
        var ids = new TreeSet<UUID>();
        for (var value : values) {
            if (!ids.add(NodeChange.id(value.textValue()))) throw invalid();
        }
        return ids;
    }

    private static Set<UUID> checked(Set<UUID> ids) {
        if (ids == null || ids.size() > 200) throw invalid();
        return java.util.Collections.unmodifiableSortedSet(new TreeSet<>(ids));
    }

    ObjectNode summary() {
        var json = JsonNodeFactory.instance.objectNode();
        var own = json.putArray("belong_node_ids");
        var managed = json.putArray("manage_node_ids");
        belong.forEach(id -> own.add(id.toString()));
        manage.forEach(id -> managed.add(id.toString()));
        return json;
    }
}
