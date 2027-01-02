package com.iam.rbac.runtime;

import java.io.IOException;
import java.io.InputStream;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.common.InternalJson;
import com.iam.org.command.NodeChange;

import static com.iam.org.command.NodeChange.invalid;

/** 内网只读请求。先校验封闭字段集和全部子对象，再交给鉴权查询。 */
public record RuntimeInput(ObjectNode body) {
    private static final ObjectMapper JSON = new ObjectMapper()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private static final String VERSION = "org_authz_version authz_version";
    private static final String CHOICE = "subject role_id grant_id " + VERSION;
    private static final String ACTIVE = "subject context " + VERSION;
    private static final String CANDIDATE = "operator job_purpose candidate_scope required_operations store_ids purpose membership_ids";
    private static final String PAGE = " limit cursor";

    public static RuntimeInput parse(InputStream input, String route) {
        byte[] bytes;
        try {
            bytes = input.readNBytes(262145);
            if (bytes.length > 262144) throw invalid();
            JsonNode json = JSON.readTree(InternalJson.utf8Body(new java.io.ByteArrayInputStream(bytes)));
            if (!(json instanceof ObjectNode object)) throw invalid();
            var request = new RuntimeInput(object);
            request.validate(route);
            return request;
        } catch (IOException malformed) {
            throw invalid();
        }
    }

    public RuntimeInput child(String field) {
        if (!(body.get(field) instanceof ObjectNode object)) throw invalid();
        return new RuntimeInput(object);
    }

    public boolean has(String field) { return body.has(field); }
    public UUID id(String field) { return NodeChange.id(body.path(field).textValue()); }
    public UUID optionalId(String field) { return has(field) ? id(field) : null; }
    public String text(String field) { return body.path(field).textValue(); }
    public long version(String field) { return body.path(field).longValue(); }
    public int limit(int fallback) { return body.path("limit").asInt(fallback); }
    public List<UUID> ids(String field) {
        var ids = new java.util.ArrayList<UUID>();
        for (var item : body.path(field)) ids.add(NodeChange.id(item.textValue()));
        return ids;
    }
    public List<String> operations(String field) {
        var codes = new java.util.ArrayList<String>();
        for (var item : body.path(field)) codes.add(item.textValue());
        return codes;
    }

    private void fields(String allowed, String required) {
        var names = Set.of(allowed.split(" "));
        body.fieldNames().forEachRemaining(key -> {
            if (!names.contains(key) || body.get(key).isNull()) throw invalid();
        });
        if (!required.isEmpty()) for (String field : required.split(" ")) if (!has(field)) throw invalid();
    }

    private static void string(String value, int max) {
        if (value == null || value.codePointCount(0,value.length()) > max || value.indexOf(0)>=0
                || value.codePoints().anyMatch(c -> c>=0xd800 && c<=0xdfff)
                || value.codePoints().allMatch(c -> Character.isWhitespace(c) || Character.isSpaceChar(c) || c==0x85))
            throw invalid();
    }

    private static void operation(String value) {
        string(value,100);
        if (!value.matches("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+")) throw invalid();
    }

    private void number(String name, long max) {
        var value = body.path(name);
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue()<1 || value.longValue()>max)
            throw invalid();
    }

    private void array(String name, int min, int max) {
        var items = body.path(name);
        if (!items.isArray() || items.size()<min || items.size()>max) throw invalid();
        var seen = new HashSet<String>();
        for (var item : items) {
            if (!seen.add(item.textValue())) throw invalid();
            if (name.endsWith("_ids")) NodeChange.id(item.textValue());
            else operation(item.textValue());
        }
    }

    private void validate(String route) {
        switch (route) {
            case "auth-state" -> {
                String fields = "account_id membership_id client_id sid";
                fields(fields,fields);
                string(text("client_id"),100);
            }
            case "roles" -> fields("subject" + PAGE,"subject");
            case "nodes" -> fields(CHOICE + " purpose parent_id query kind" + PAGE, "subject role_id purpose " + VERSION);
            case "context" -> fields(CHOICE + " view","subject role_id " + VERSION);
            case "scope","operator","filter","stores/batch","check" -> {
                String required = ACTIVE + (route.equals("check") ? " operations" : " operation");
                if (!route.equals("operator")) required += " purpose";
                if (!route.equals("scope") && !route.equals("operator")) required += " store_ids";
                fields(required,required);
            }
            case "binding","selection" -> {
                String required = "role_id grant_id" + (route.equals("selection") ? " view context_version" : "");
                fields(required,required);
            }
            case "jobs/check" -> {
                String required = "job_purpose membership_id binding operations store_ids purpose";
                fields(required,required);
            }
            case "candidates","eligibility" -> {
                boolean batch = route.equals("eligibility");
                fields(CANDIDATE + (batch ? "" : PAGE),"candidate_scope required_operations store_ids purpose"
                        + (batch ? " membership_ids" : ""));
                if (has("operator")==has("job_purpose")) throw invalid();
                if (!Set.of("ALLOW_SELF","EXCLUDE_SELF").contains(body.path("candidate_scope").asText())) throw invalid();
            }
            case "directory" -> fields("since_directory_version org_directory_version" + PAGE,"");
            default -> throw invalid();
        }
        if (has("subject")) child("subject").validate("auth-state");
        if (has("operator")) child("operator").validate("operator");
        if (has("context")) child("context").validate("selection");
        if (has("binding")) child("binding").validate("binding");
        if (has("view")) {
            var view = child("view");
            switch (view.body.path("kind").asText()) {
                case "TENANT" -> view.fields("kind","kind");
                case "ORG","STORE" -> { view.fields("kind id","kind id"); view.id("id"); }
                default -> throw invalid();
            }
        }
        for (String key : List.of("account_id","membership_id","sid","role_id","grant_id","parent_id")) optionalId(key);
        for (String name : List.of("org_authz_version","authz_version","since_directory_version","org_directory_version"))
            if (has(name)) number(name,9007199254740991L);
        if (has("context_version") && (!body.get("context_version").isTextual()
                || !text("context_version").matches("[1-9][0-9]{0,18}"))) throw invalid();
        if (has("job_purpose") && !body.get("job_purpose").asText().matches("[A-Z][A-Z0-9_]{0,31}")) throw invalid();
        if (has("kind") && !Set.of("HQ","REGION","AREA","DEPARTMENT","STORE").contains(body.get("kind").asText())) throw invalid();
        if (has("purpose") && !Set.of("NEW","OPEN","HISTORY").contains(body.get("purpose").asText())) throw invalid();
        if (has("operation")) operation(text("operation"));
        if (has("operations")) array("operations",1,32);
        if (has("required_operations")) array("required_operations",1,32);
        if (has("membership_ids")) array("membership_ids",1,200);
        if (has("store_ids")) array("store_ids",route.equals("filter") || route.equals("stores/batch") ? 1 : 0,200);
        if (has("query")) string(text("query"),100);
        if (has("cursor")) string(text("cursor"),2048);
        if (has("limit")) number("limit",route.equals("directory") ? 500 : 100);
    }
}
