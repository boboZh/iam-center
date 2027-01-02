package com.iam.token;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.tenant.MemberTls;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import static org.awaitility.Awaitility.await;
import static org.assertj.core.api.Assertions.assertThat;

@MockitoSpyBean(types = JdbcTemplate.class)
class RuntimeIT extends SessionFixture {
    private static final MemberTls TLS = new MemberTls();
    private static final ObjectMapper JSON = new ObjectMapper();
    @LocalServerPort int port;
    private UUID product, member, hq, west, a, b, c;
    private ObjectNode binding, subject, context;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        TLS.configure(registry);
        registry.add("iam.issuer", () -> "https://iam.test");
        registry.add("iam.internal.runtime.form-api.operations", () ->
                "auth-state,roles,nodes,context,check,scope,filter,stores/batch,candidates,eligibility,jobs/check");
        registry.add("iam.internal.runtime.form-api.job-purposes", () -> "DELIVER");
        for (String name : List.of("directories","publishers")) {
            String prefix = "iam.internal." + name + "[0].";
            registry.add(prefix+"service-id", () -> name);
            registry.add(prefix+"product-code", () -> "FORM");
            registry.add(prefix+"certificate-sha256", () -> name.equals("directories") ? TLS.otherFingerprint : TLS.deniedFingerprint);
            registry.add(prefix+"sources[0]", () -> "127.0.0.1");
        }
    }

    @BeforeEach
    void seed() {
        jdbc.update("INSERT INTO iam_org_state(tenant_id) VALUES (?)",tenant);
        hq = node(null,"HQ","总部");
        west = node(hq,"REGION","西区");
        a = node(hq,"STORE","A");
        b = node(west,"STORE","B");
        c = node(west,"STORE","C");
        product = jdbc.queryForObject("SELECT id FROM iam_product WHERE product_code='FORM'",UUID.class);
        member = jdbc.queryForObject("SELECT id FROM iam_account_tenant WHERE tenant_id=? AND account_id=?",UUID.class,tenant,account);
        create("WEB");
        for (String code : List.of("task.read","task.edit","task.assign","task.eligible","task.server","task.mini","task.config","task.resource")) {
            String kind = code.endsWith("config") ? "TENANT" : code.endsWith("resource") ? "RESOURCE" : "STORE";
            String client = code.endsWith("server") ? "SERVER" : code.endsWith("mini") ? "WECHAT_MINI" : "WEB";
            jdbc.update("""
                    INSERT INTO iam_permission VALUES (?,?,?,'任务',ARRAY[?]::text[],?,?,true,'ACTIVE')
                    ON CONFLICT DO NOTHING
                    """,product,code,code,client,kind,code.endsWith("eligible"));
        }
        relation(member,west,"MANAGE");
        relation(member,a,"BELONG");
        binding = grant(member,"ORG_SUBTREE","task.read","task.assign","task.eligible","task.server","task.mini");
        subject = JSON.createObjectNode().put("account_id",account.toString()).put("membership_id",member.toString())
                .put("client_id",web.getClientId()).put("sid",sid.toString());
        context = binding.deepCopy().put("context_version","1");
        context.putObject("view").put("kind","ORG").put("id",west.toString());
    }

    private UUID node(UUID parent, String kind, String name) {
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_org_node(tenant_id,parent_id,kind,name) VALUES (?,?,?,?) RETURNING id
                """,UUID.class,tenant,parent,kind,name);
        if (kind.equals("STORE"))
            jdbc.update("INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage) VALUES (?,?,?,'REGULAR')",tenant,id,name);
        return id;
    }

    private void relation(UUID person, UUID node, String kind) {
        jdbc.update("INSERT INTO iam_member_node VALUES (?,?,?,?)",tenant,person,node,kind);
    }

    private UUID offline() {
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                VALUES (?,'test','离线员工','PERSONAL') RETURNING account_id
                """,UUID.class,Long.toString(phones.incrementAndGet()));
        return jdbc.queryForObject("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?) RETURNING id",
                UUID.class,id,tenant);
    }

    private ObjectNode grant(UUID person, String scope, String... codes) {
        UUID role = jdbc.queryForObject("INSERT INTO iam_access_role(tenant_id,name,kind) VALUES (?,?,'CUSTOM') RETURNING id",
                UUID.class,tenant,UUID.randomUUID().toString());
        jdbc.update("INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type) VALUES (?,?,?,?::iam_range_kind)",
                tenant,role,product,scope);
        for (String code : codes) jdbc.update("INSERT INTO iam_role_permission VALUES (?,?,?,?)",tenant,role,product,code);
        UUID id = jdbc.queryForObject("""
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id) VALUES (?,?,?,?) RETURNING id
                """,UUID.class,tenant,person,role,product);
        return JSON.createObjectNode().put("role_id",role.toString()).put("grant_id",id.toString());
    }

    private JsonNode send(HttpClient client, String route, Object body, int status) throws Exception {
        var uri = URI.create("https://127.0.0.1:"+port+"/internal/iam/v2/tenants/"+tenant+"/"+route);
        var request = HttpRequest.newBuilder(uri).header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build();
        var response = client.send(request,HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as(route+" "+response.body()).isEqualTo(status);
        return JSON.readTree(response.body());
    }

    private void assertConflictAudit(JsonNode error, String action, String reason) {
        assertThat(error.required("code").asText()).isEqualTo(reason);
        String requestId = error.required("request_id").asText();
        await().atMost(Duration.ofSeconds(3)).untilAsserted(() ->
                assertThat(jdbc.queryForList("""
                        SELECT summary FROM iam_audit_log WHERE request_id=? AND tenant_id=? AND action=?
                            AND result='FAILURE'
                        """, String.class, requestId, tenant, action)).containsExactly(reason));
    }

    private JsonNode post(String path, Object body) throws Exception { return send(TLS.service,path,body,200); }
    private ObjectNode base() {
        return JSON.createObjectNode().put("org_authz_version",1).put("authz_version",1).set("subject",subject);
    }
    private ObjectNode action() {
        return base().put("purpose","NEW").put("operation","task.read").set("context",context);
    }

    @Test
    void certificateAndSessionBoundaries() throws Exception {
        assertThat(post("auth-state",subject).size()).isEqualTo(11);
        send(TLS.anonymous,"auth-state",subject,403);
        send(TLS.denied,"auth-state",subject,403);
        send(TLS.other,"roles",JSON.createObjectNode().set("subject",subject),403);
        send(TLS.service,"directory","{}",403);
        send(TLS.service,"auth-state",subject.deepCopy().put("client_id","other"),401);
        send(TLS.service,"roles","{\"subject\":{},\"subject\":"+subject+"}",400);
        send(TLS.service,"roles",base(),400);
        send(TLS.service,"scope",action().put("authz_version",2),401);
        var conflict = send(TLS.service,"scope",action().put("org_authz_version",2),409);
        assertConflictAudit(conflict, "V2_SCOPE", "VERSION_CONFLICT");
        jdbc.update("UPDATE iam_authz_state SET authz_version=2 WHERE tenant_id=?",tenant);
        assertThat(send(TLS.service,"auth-state",subject,401).path("code").asText()).isEqualTo("REAUTH_REQUIRED");
    }

    @Test
    void choicesContextsAndPurposeFilteringBeforePagination() throws Exception {
        ObjectNode roles = JSON.createObjectNode().set("subject",subject);
        assertThat(post("roles",roles).at("/items/0/can_use_tenant_view").asBoolean(true)).isFalse();
        ObjectNode selection = base().setAll(binding);
        assertThat(post("context",selection).path("binding")).isEqualTo(binding);
        selection.remove("grant_id");
        assertThat(post("context",selection.set("view",context.path("view"))).path("view_name").asText()).isEqualTo("西区");
        selection.putObject("view").put("kind","TENANT");
        send(TLS.service,"context",selection,403);
        selection.remove("view");
        selection.put("kind","STORE").put("limit",1);
        send(TLS.service,"nodes",selection,400);
        jdbc.update("UPDATE iam_org_node SET status='DISABLED' WHERE id=?",b);
        assertThat(post("nodes",selection.put("purpose","NEW")).at("/items/0/id").asText()).isEqualTo(c.toString());
        var first = post("nodes",selection.put("purpose","OPEN"));
        assertThat(first.at("/items/0/id").asText()).isEqualTo(b.toString());
        selection.put("cursor",first.path("next_cursor").asText());
        assertThat(post("nodes",selection).at("/items/0/id").asText()).isEqualTo(c.toString());
        send(TLS.service,"nodes",selection.put("purpose","HISTORY"),409);
        selection.remove("cursor");
        jdbc.update("UPDATE iam_org_node SET status='ARCHIVED' WHERE id=?",west);
        assertThat(post("nodes",selection).at("/items/0/effective_status").asText()).isEqualTo("ARCHIVED");
        assertThat(post("nodes",selection.put("purpose","OPEN")).path("items")).isEmpty();
    }

    @Test
    void noUnionAndNoInteractiveQualificationOrServer() throws Exception {
        grant(member,"OWN_STORES","task.edit");
        var input = action();
        assertThat(post("scope",input).at("/root_node_ids/0").asText()).isEqualTo(west.toString());
        input.putArray("store_ids").add(a.toString()).add(b.toString());
        assertThat(post("filter",input).path("included").toString()).isEqualTo("[\""+b+"\"]");
        var stores = post("stores/batch",input).path("items");
        assertThat(stores.size()).isOne();
        assertThat(stores.at("/0/ancestor_path/0/id").asText()).isEqualTo(west.toString());
        input.remove("operation");
        input.putArray("operations").add("task.read").add("task.edit").add("task.server").add("task.mini").add("task.eligible");
        assertThat(post("check",input).at("/operation_results/0/allowed").asBoolean(true)).isFalse();
        input.putArray("store_ids").add(b.toString()).add(c.toString());
        var decision = post("check",input);
        assertThat(decision.path("restriction").asText()).isEqualTo("DENY");
        assertThat(decision.at("/operation_results/0/allowed").asBoolean()).isTrue();
        for (int i=1;i<5;i++) assertThat(decision.at("/operation_results/"+i+"/allowed").asBoolean(true)).isFalse();
        input.putArray("store_ids");
        assertThat(post("check",input).at("/operation_results/0/allowed").asBoolean(true)).isFalse();
    }

    @Test
    void directoryDedicatedDeltaAndConcurrentChange() throws Exception {
        var page = send(TLS.other,"directory","{\"limit\":1}",200);
        var next = JSON.createObjectNode().put("limit",1).put("cursor",page.path("next_cursor").asText()).put("org_directory_version",1);
        send(TLS.other,"directory",next,200);
        jdbc.update("UPDATE iam_org_state SET org_directory_version=2 WHERE tenant_id=?",tenant);
        jdbc.update("UPDATE iam_org_node SET name='新店名',directory_version=2 WHERE id=?",a);
        var stale = send(TLS.other,"directory",next,409);
        assertConflictAudit(stale, "V2_DIRECTORY", "CURSOR_STALE");
        var delta = send(TLS.other,"directory","{\"since_directory_version\":1}",200);
        assertThat(delta.path("items").size()).isOne();
        assertThat(delta.at("/items/0/name").asText()).isEqualTo("新店名");
    }

    @Test
    void narrowedStoreAndBranchMustRemainUnderCurrentManagement() throws Exception {
        UUID branch = node(west,"AREA","分区");
        UUID child = node(branch,"STORE","D");
        for (UUID root : List.of(b,branch)) {
            jdbc.update("INSERT INTO iam_grant_node VALUES (?,?,?,?,'USE')",tenant,
                    UUID.fromString(binding.path("grant_id").asText()),product,root);
        }
        ObjectNode selection = base().setAll(binding);
        selection.put("purpose","NEW").put("kind","STORE");
        var input = JSON.createObjectNode().put("job_purpose","DELIVER").put("purpose","NEW")
                .put("candidate_scope","EXCLUDE_SELF");
        input.putArray("required_operations").add("task.read").add("task.eligible");
        input.putArray("membership_ids").add(member.toString());
        input.putArray("store_ids").add(b.toString()).add(child.toString());
        assertThat(post("nodes",selection).path("items").size()).isEqualTo(2);
        assertThat(post("candidates",input).path("items").size()).isOne();
        jdbc.update("UPDATE iam_org_node SET parent_id=? WHERE id=?",hq,b);
        var remaining = post("nodes",selection).path("items");
        assertThat(remaining.size()).isOne();
        assertThat(remaining.at("/0/id").asText()).isEqualTo(child.toString());
        assertThat(post("candidates",input).path("items")).isEmpty();
        input.putArray("store_ids").add(child.toString());
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean()).isTrue();
        jdbc.update("UPDATE iam_org_node SET parent_id=? WHERE id=?",hq,branch);
        assertThat(post("nodes",selection).path("items")).isEmpty();
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean(true)).isFalse();
        context.putObject("view").put("kind","STORE").put("id",child.toString());
        send(TLS.service,"scope",action(),403);
        // 即使仍直接管理该店，也不能借已迁出的上级收窄根继续操作。
        relation(member,child,"MANAGE");
        assertThat(post("nodes",selection).path("items")).isEmpty();
        assertThat(post("candidates",input).path("items")).isEmpty();
    }

    @Test
    void sparseCandidatesUseOneGrantQueryAndPageDistinctQualifiedMembers() throws Exception {
        long last = phones.addAndGet(205);
        jdbc.update("""
                WITH people AS (
                    INSERT INTO iam_account(phone,password_hash,display_name,account_type)
                    SELECT (? - i)::text,'test','普通员工','PERSONAL' FROM generate_series(0,204) i
                    RETURNING account_id
                ), members AS (
                    INSERT INTO iam_account_tenant(tenant_id,account_id) SELECT ?,account_id FROM people RETURNING id
                )
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id)
                SELECT ?,id,?,? FROM members
                """,last,tenant,tenant,UUID.fromString(binding.path("role_id").asText()),product);
        var input = JSON.createObjectNode().put("job_purpose","DELIVER").put("purpose","NEW")
                .put("candidate_scope","EXCLUDE_SELF").put("limit",1);
        input.putArray("required_operations").add("task.edit").add("task.eligible");
        input.putArray("store_ids").add(b.toString()).add(c.toString());
        org.mockito.Mockito.clearInvocations(jdbc);
        assertThat(post("candidates",input).path("items")).isEmpty();
        long queries = org.mockito.Mockito.mockingDetails(jdbc).getInvocations().stream()
                .filter(call -> call.getMethod().getName().equals("query")
                        && call.getMethod().getParameterTypes()[1] == org.springframework.jdbc.core.RowCallbackHandler.class
                        && call.getArgument(0) instanceof String sql && sql.contains("iam_member_grant")).count();
        assertThat(queries).isOne();
        UUID other = offline();
        for (UUID id : List.of(member,other)) {
            grant(id,"TENANT","task.edit","task.eligible");
            grant(id,"TENANT","task.edit","task.eligible");
        }
        var first = post("candidates",input);
        var second = post("candidates",input.deepCopy().put("cursor",first.required("next_cursor").asText()));
        assertThat(second.has("next_cursor")).isFalse();
        assertThat(List.of(first,second)).extracting(page -> page.at("/items/0/membership_id").asText())
                .containsExactlyInAnyOrder(member.toString(),other.toString());
        String key = "iam:authz:"+tenant+":"+other+":"+product;
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())",key);
        try {
            input.remove("limit");
            input.putArray("membership_ids").add(other.toString());
            send(TLS.service,"candidates",input,503);
            send(TLS.service,"eligibility",input,503);
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?",key);
        }
    }

    @Test
    void explicitlyRequestedMemberIsCheckedForProtectionBeforeFilteringByOldScope() throws Exception {
        UUID person = offline();
        relation(person,a,"BELONG");
        grant(person,"SELF","task.read","task.eligible");
        var input = JSON.createObjectNode().put("job_purpose","DELIVER").put("purpose","NEW")
                .put("candidate_scope","ALLOW_SELF");
        input.putArray("membership_ids").add(person.toString());
        input.putArray("required_operations").add("task.read").add("task.eligible");
        input.putArray("store_ids").add(b.toString());
        String key = "iam:authz:"+tenant+":"+person+":"+product;
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())",key);
        try {
            send(TLS.service,"eligibility",input,503);
            send(TLS.service,"candidates",input,503);
            var unrelated = input.deepCopy();
            unrelated.putArray("membership_ids").add(UUID.randomUUID().toString());
            assertThat(post("eligibility",unrelated).at("/items/0/eligible").asBoolean(true)).isFalse();
        } finally {
            jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?",key);
        }
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean(true)).isFalse();
        relation(person,b,"BELONG");
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean()).isTrue();
    }

    @Test
    void offlineSelfRecheckUsesOneGrantAndAllStores() throws Exception {
        UUID person = offline();
        relation(person,a,"BELONG");
        relation(person,west,"MANAGE");
        grant(person,"SELF","task.read","task.eligible");
        var input = JSON.createObjectNode().put("job_purpose","DELIVER").put("purpose","NEW");
        input.putArray("membership_ids").add(person.toString()).add(UUID.randomUUID().toString());
        input.putArray("required_operations").add("task.read").add("task.eligible");
        input.putArray("store_ids").add(a.toString());
        for (String route : List.of("eligibility","candidates")) {
            send(TLS.service,route,input,400);
            send(TLS.service,route,input.deepCopy().put("candidate_scope","UNKNOWN"),400);
            send(TLS.service,route,input.deepCopy().put("candidate_scope","ALLOW_SELF").set("operator",action()),400);
        }
        input.put("candidate_scope","ALLOW_SELF");
        assertThat(post("candidates",input).at("/items/0/membership_id").asText()).isEqualTo(person.toString());
        var checked = post("eligibility",input);
        assertThat(checked.at("/items/0/eligible").asBoolean()).isTrue();
        assertThat(checked.at("/items/1/eligible").asBoolean(true)).isFalse();
        input.putArray("store_ids").add(b.toString());
        assertThat(post("candidates",input).path("items")).isEmpty();
        grant(person,"ORG_SUBTREE","task.read");
        grant(person,"ORG_SUBTREE","task.eligible");
        input.put("candidate_scope","EXCLUDE_SELF");
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean(true)).isFalse();
        var complete = grant(person,"ORG_SUBTREE","task.read","task.eligible");
        var op = action().put("operation","task.assign");
        op.remove("purpose");
        input.remove("job_purpose");
        input.set("operator",op);
        assertThat(post("candidates",input).path("items").size()).isOne();
        jdbc.update("UPDATE iam_member_grant SET revoked_at=now() WHERE id=?",UUID.fromString(complete.path("grant_id").asText()));
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean(true)).isFalse();
        input.putArray("store_ids").add(a.toString());
        send(TLS.service,"eligibility",input,403);
    }

    @Test
    void jobRequiresExactGrantAndAuthorizedPurpose() throws Exception {
        var job = JSON.createObjectNode().put("membership_id",member.toString()).put("purpose","OPEN").put("job_purpose","OTHER");
        job.set("binding",binding);
        job.putArray("operations").add("task.read");
        job.putArray("store_ids").add(c.toString());
        send(TLS.service,"jobs/check",job,403);
        var decision = post("jobs/check",job.put("job_purpose","DELIVER"));
        assertThat(decision.path("allowed").asBoolean()).isTrue();
        assertThat(decision.path("max_age_seconds").asInt(-1)).isZero();
        job.putArray("store_ids").add(a.toString());
        assertThat(post("jobs/check",job).path("allowed").asBoolean(true)).isFalse();
        binding.put("grant_id",UUID.randomUUID().toString());
        send(TLS.service,"jobs/check",job,403);
    }

    private void expand(int first, int last) {
        jdbc.update("""
                WITH inserted AS (
                  INSERT INTO iam_org_node(tenant_id,parent_id,kind,name)
                  SELECT ?,?,'STORE','门店'||i FROM generate_series(?,?) i RETURNING tenant_id,id,name)
                INSERT INTO iam_store(tenant_id,store_id,store_code,lifecycle_stage)
                SELECT tenant_id,id,name,'REGULAR' FROM inserted
                """,tenant,west,first,last);
    }

    @Test
    void scopeAndChoicesAreBoundedAtTenAndTenThousandStores() throws Exception {
        expand(3,10);
        ObjectNode roles = JSON.createObjectNode().set("subject",subject);
        var summary = post("roles",roles);
        var scope = post("scope",action());
        expand(11,10000);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_org_node WHERE parent_id=?",Integer.class,west))
                .isEqualTo(10000);
        assertThat(post("roles",roles)).isEqualTo(summary);
        assertThat(post("scope",action())).isEqualTo(scope);
        assertThat(scope.path("mode").asText()).isEqualTo("SUBTREE_ROOTS");
        assertThat(scope.has("store_ids")).isFalse();

        var limited = grant(member,"ASSIGNED_STORES","task.read");
        jdbc.update("""
                INSERT INTO iam_grant_node SELECT tenant_id,?,?,id,'USE' FROM iam_org_node
                WHERE parent_id=? ORDER BY name,id LIMIT 201
                """,UUID.fromString(limited.path("grant_id").asText()),product,west);
        context.setAll(limited);
        context.putObject("view").put("kind","TENANT");
        assertThat(post("scope",action()).path("mode").asText()).isEqualTo("FILTER_REQUIRED");
    }

    @Test
    void selfNarrowingNoStoreJobsAndBoundCandidateCursor() throws Exception {
        UUID person = offline();
        relation(person,a,"BELONG");
        relation(person,b,"BELONG");
        var self = grant(person,"SELF","task.read","task.resource");
        jdbc.update("INSERT INTO iam_grant_node VALUES (?,?,?,?,'USE')",tenant,
                UUID.fromString(self.path("grant_id").asText()),product,a);
        var input = JSON.createObjectNode().put("job_purpose","DELIVER").put("purpose","OPEN")
                .put("candidate_scope","ALLOW_SELF");
        input.putArray("required_operations").add("task.read");
        input.putArray("store_ids").add(b.toString());
        input.putArray("membership_ids").add(person.toString());
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean(true)).isFalse();
        input.putArray("store_ids").add(a.toString());
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean()).isTrue();
        input.putArray("store_ids");
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean(true)).isFalse();
        input.putArray("required_operations").add("task.resource");
        assertThat(post("eligibility",input).at("/items/0/eligible").asBoolean()).isTrue();
        input.remove("membership_ids");
        grant(offline(),"SELF","task.resource");
        var first = post("candidates",input.put("limit",1));
        input.put("cursor",first.path("next_cursor").asText());
        assertThat(post("candidates",input).at("/items/0/membership_id")).isNotEqualTo(first.at("/items/0/membership_id"));
        send(TLS.service,"candidates",input.put("candidate_scope","EXCLUDE_SELF"),409);
        var job = JSON.createObjectNode().put("membership_id",person.toString()).put("purpose","HISTORY").put("job_purpose","DELIVER");
        job.putArray("store_ids");
        job.set("binding",self);
        job.putArray("operations").add("task.resource");
        assertThat(post("jobs/check",job).path("restriction").asText()).isEqualTo("SELF");
    }

    @Test
    void liveGuardRetirementAndStructuralChanges() throws Exception {
        String key = "iam:authz:"+tenant+":"+member+":"+product;
        jdbc.update("INSERT INTO iam_auth_state_guard(state_key,operation_id) VALUES (?,gen_random_uuid())",key);
        send(TLS.service,"auth-state",subject,503);
        send(TLS.service,"scope",action(),503);
        jdbc.update("DELETE FROM iam_auth_state_guard WHERE state_key=?",key);
        var check = action();
        check.remove("operation");
        check.putArray("operations").add("task.read");
        check.putArray("store_ids").add(b.toString());
        assertThat(post("check",check).path("allowed").asBoolean()).isTrue();
        jdbc.update("UPDATE iam_org_node SET parent_id=? WHERE id=?",hq,b);
        jdbc.update("UPDATE iam_org_state SET org_authz_version=2 WHERE tenant_id=?",tenant);
        send(TLS.service,"check",check,409);
        check.put("org_authz_version",2);
        assertThat(post("check",check).path("allowed").asBoolean(true)).isFalse();
        check.putArray("store_ids").add(c.toString());
        assertThat(post("check",check).path("allowed").asBoolean()).isTrue();
        try {
            jdbc.update("UPDATE iam_permission SET status='RETIRED' WHERE product_id=? AND permission_code='task.read'",product);
            assertThat(post("check",check).path("allowed").asBoolean(true)).isFalse();
        } finally {
            jdbc.update("UPDATE iam_permission SET status='ACTIVE' WHERE product_id=? AND permission_code='task.read'",product);
        }
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?",tenant);
        send(TLS.service,"check",check,403);
        send(TLS.other,"directory","{}",403);
    }
}
