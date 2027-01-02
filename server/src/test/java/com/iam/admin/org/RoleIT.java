package com.iam.admin.org;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.JsonNode;
import com.iam.audit.v2.CommandAudit.Actor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static com.iam.org.affiliation.GrantScope.IAM;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;

class RoleIT extends MemberFixture {
    private static final String REV = "X-Expected-Revision";
    private static final String KEY = "Idempotency-Key";
    private UUID product;
    private String rolesPath;

    @BeforeEach
    void prepare() {
        permissions = Set.of("org.move", "org.status", "member.read", "member.assign", "role.read", "grant.assign",
                "grant.revoke", "role.holders", "role.create", "role.update", "role.domain", "role.delegation");
        rolesPath = base + "/roles";
        product = product();
    }

    UUID product() {
        UUID id = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES (?,'巡店') RETURNING id",
                UUID.class, code().toUpperCase());
        jdbc.update("INSERT INTO iam_permission_domain VALUES (?,?,1)", id, id);
        jdbc.update("INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at) VALUES (?,?,now())", tenant, id);
        jdbc.update("""
                INSERT INTO iam_permission SELECT ?,code,code,'操作',ARRAY['WEB'],kind,false,config,status
                FROM (VALUES ('task.read','STORE',true,'ACTIVE'),('task.create','REGION',true,'ACTIVE'),
                             ('task.all','TENANT',true,'ACTIVE'),('task.old','STORE',true,'RETIRED'),
                             ('task.fixed','STORE',false,'ACTIVE')) seed(code,kind,config,status)
                """, id);
        return id;
    }

    private String domain(UUID productId, String scope, String... codes) throws Exception {
        return JSON.writeValueAsString(Map.of("product_id", productId, "scope_type", scope, "permission_codes", codes));
    }

    private UUID create(String name, String domains) throws Exception {
        String input = "{\"name\":\"" + name + "\",\"domains\":[" + domains + "]}";
        return resource(ok(write(post(rolesPath), input).header(KEY, UUID.randomUUID()), policy() + 1));
    }

    private UUID resource(JsonNode response) {
        return UUID.fromString(response.path("resource_id").asText());
    }

    private String grant(UUID id, UUID productId, UUID... use) throws Exception {
        return JSON.writeValueAsString(Map.of("role_id", id, "product_id", productId, "use_node_ids", use));
    }

    private MockHttpServletRequestBuilder assign(UUID who, String input, UUID key) {
        return write(post(base + "/members/" + who + "/grants"), input).header(KEY, key);
    }

    private UUID give(UUID who, String input) throws Exception {
        return resource(ok(assign(who, input, UUID.randomUUID()), policy() + 1));
    }

    private MockHttpServletRequestBuilder read(String path) {
        return get(path).header(CONTEXT, "1");
    }

    private MockHttpServletRequestBuilder revoke(UUID grant, long revision) {
        return write(post(base + "/grants/" + grant + "/revoke"), "").header(REV, revision);
    }

    private MockHttpServletRequestBuilder allow(UUID source, UUID target, long revision) throws Exception {
        String input = JSON.writeValueAsString(Map.of("assignable_roles", List.of(Map.of("role_id", target, "product_id", product))));
        return write(put(rolesPath + "/" + source + "/delegation"), input).header(REV, revision);
    }

    @Test
    void grantReplayAndRejectedStaleContextKeepTheProductAndActor() throws Exception {
        UUID role = create("业务授权",domain(product,"TENANT","task.all"));
        String input = grant(role,product);
        UUID key = UUID.randomUUID();
        UUID id = resource(ok(assign(member,input,key),3));
        assertThat(resource(ok(assign(member,input,key),3))).isEqualTo(id);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE target=? AND product_id=?
                  AND action='grant.create' AND result='SUCCESS' AND affected_summary->>'replay'='true'
                """,Integer.class,id.toString(),product)).isOne();
        var rejected = error(assign(member,input,UUID.randomUUID()).with(request -> {
            request.removeHeader(CONTEXT);
            request.addHeader(CONTEXT,"2");
            return request;
        }),409,"ROLE_CONTEXT_CHANGED");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE request_id=? AND actor_id=? AND membership_id=?
                  AND target=? AND product_id=? AND action='grant.create' AND result='FAILURE' AND summary='ROLE_CONTEXT_CHANGED'
                """,Integer.class,rejected.path("request_id").asText(),actor.accountId(),actor.membershipId(),
                member.toString(),product)).isOne();
        error(revoke(id,2),409,"VERSION_CONFLICT");
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE product_id=? AND target=? AND action='grant.revoke' AND result='FAILURE'
                """,Integer.class,product,id.toString())).isOne();
    }

    @Test
    void savingUnchangedGrantAuditsItsProductWithoutInvalidatingSessions() throws Exception {
        UUID role = create("业务授权", domain(product, "TENANT", "task.all"));
        UUID id = give(member, grant(role, product));
        long currentPolicy = policy();
        var receipt = ok(write(put(base + "/grants/" + id), "{\"use_node_ids\":[]}").header(REV, 1), currentPolicy);
        assertThat(resource(receipt)).isEqualTo(id);
        assertThat(jdbc.queryForObject("""
                SELECT product_id=? AND affected_summary->>'product_id'=? AND before_version=1 AND after_version=1
                    AND affected_summary->>'requires_relogin'='false' AND affected_summary->>'affected_domains'='0'
                FROM iam_audit_log WHERE target=? AND action='grant.update' AND result='SUCCESS'
                """, Boolean.class, product, product.toString(), id.toString())).isTrue();
        assertThat(jdbc.queryForObject("""
                SELECT authz_version FROM iam_authz_state WHERE tenant_id=? AND membership_id=? AND product_id=?
                """, Long.class, tenant, member, product)).isEqualTo(2);
    }

    @Test
    void validateTwoHundredDelegatedTargetsAsProductRolePairs() throws Exception {
        UUID source = create("委派",domain(IAM,"TENANT","grant.assign"));
        var ids = jdbc.queryForList("""
                WITH roles AS (
                    INSERT INTO iam_access_role(tenant_id,kind,name)
                    SELECT ?,'CUSTOM','Target'||i FROM generate_series(1,200) i RETURNING tenant_id,id
                ), domains AS (
                    INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type)
                    SELECT tenant_id,id,?,'OWN_STORES' FROM roles RETURNING tenant_id,role_id,product_id
                )
                INSERT INTO iam_role_permission SELECT tenant_id,role_id,product_id,'task.read' FROM domains RETURNING role_id
                """,UUID.class,tenant,product);
        var keys = ids.stream().map(id -> Map.of("role_id",id,"product_id",product)).collect(java.util.stream.Collectors.toList());
        String path = rolesPath+"/"+source+"/delegation";
        UUID other = product();
        var last = keys.set(199,Map.of("role_id",ids.getLast(),"product_id",other));
        error(write(put(path),JSON.writeValueAsString(Map.of("assignable_roles",keys))).header(REV,1),403,"ACCESS_DENIED");
        keys.set(199,last);
        ok(write(put(path),JSON.writeValueAsString(Map.of("assignable_roles",keys))).header(REV,1),3);
        assertThat(ok(read(path),3).path("assignable_roles").size()).isEqualTo(200);
    }

    @Test
    void copyTemplateAndValidateCatalogAndRevision() throws Exception {
        jdbc.update("INSERT INTO iam_catalog_release(product_id,version,manifest,request_id) VALUES (?,1,'{}',gen_random_uuid())", product);
        UUID template = jdbc.queryForObject("""
                INSERT INTO iam_role_template(product_id,version,template_code,name,scope_type)
                VALUES (?,1,'STAFF','店员','OWN_STORES') RETURNING template_id
                """, UUID.class, product);
        jdbc.update("INSERT INTO iam_template_permission VALUES (?,?,'task.read')", template, product);
        var copy = JSON.readTree(domain(product,"OWN_STORES","task.read")).deepCopy();
        ((com.fasterxml.jackson.databind.node.ObjectNode)copy).put("template_id",template.toString());
        UUID id = create("复制", copy.toString());
        String path = rolesPath + "/" + id;
        assertThat(ok(read(path), 2).at("/domains/0/template_id").asText()).isEqualTo(template.toString());
        assertThat(ok(read(path + "/holders"), 2).get("items").size()).isZero();
        var url = path + "/domains/" + product;
        jdbc.update("UPDATE iam_permission_domain SET catalog_version=2 WHERE product_id=?",product);
        assertThat(ok(write(put(url), copy.toString()).header(REV,1),2).path("revision").asLong()).isOne();
        assertThat(ok(read(path),2).at("/domains/0/template_id").asText()).isEqualTo(template.toString());
        for (String code : List.of("task.old","task.fixed","task.unknown","task.all","task.create")) {
            error(write(put(url), domain(product, "OWN_STORES", code)).header(REV, 1), 400, "INVALID_REQUEST");
        }
        error(write(put(url), domain(IAM, "OWN_STORES", "role.read")).header(REV, 1), 400, "INVALID_REQUEST");
        error(write(patch(path), "{\"name\":\"过期\"}").header(REV, 2),409,"VERSION_CONFLICT");
        ok(write(patch(path), "{\"name\":\"新名称\"}").header(REV, 1), 3);
        ok(write(put(url), domain(product,"OWN_STORES")).header(REV, 2), 4);
        error(assign(member, grant(id, product), UUID.randomUUID()), 403, "ACCESS_DENIED");
        assertThat(ok(read(path), 4).at("/domains/0/permission_codes").isEmpty()).isTrue();
        assertThat(ok(read(rolesPath).param("product_id",product.toString()),4).at("/items/0/name").asText()).isEqualTo("新名称");
    }

    @Test
    void inheritedAndNarrowedGrantsFollowMembershipWithoutCopyingNodes() throws Exception {
        UUID supervisor = create("督导", domain(product, "ORG_SUBTREE", "task.create"));
        UUID manager = create("店长", domain(product, "OWN_STORES", "task.read"));
        link(member,"BELONG",a);
        link(member,"MANAGE",west);
        String inherited = grant(supervisor, product);
        var p = ok(preview("GRANT_CREATE", member, inherited), 3);
        assertThat(p.get("affected_stores").asInt()).isOne();
        assertThat(p.at("/affected_samples/0/role_ids/0").asText()).isEqualTo(supervisor.toString());
        UUID id = give(member, inherited);
        UUID own = give(member, grant(manager, product, a));
        assertThat(jdbc.queryForObject("""
                SELECT product_id=? AND after_state->>'role_id'=? AND affected_summary->>'affected_members'='1'
                FROM iam_audit_log WHERE target=? AND action='grant.create' AND result='SUCCESS'
                """,Boolean.class,product,manager.toString(),own.toString())).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_grant_node WHERE grant_id=?",Integer.class,id)).isZero();
        error(replace(member, body(List.of(b), List.of(west))),400,"INVALID_REQUEST");
        ok(revoke(own,1),6);
        ok(replace(member,body(List.of(b),List.of(east))),7);
        String change = JSON.writeValueAsString(Map.of("use_node_ids", List.of(dept)));
        ok(write(put(base + "/grants/" + id),change).header(REV,1),8);
        error(revoke(id,1),409,"VERSION_CONFLICT");
        error(replace(member, body(List.of(a),List.of(west))),400,"INVALID_REQUEST");
        error(write(put(rolesPath + "/" + supervisor + "/domains/" + product),
                domain(product,"TENANT","task.create")).header(REV,1),409,"REQUEST_CONFLICT");
        var roleImpact = ok(preview("ROLE_STATUS", supervisor, "{\"status\":\"DISABLED\"}"),8);
        assertThat(roleImpact.at("/affected_samples/0/membership_id").asText()).isEqualTo(member.toString());
        assertThat(roleImpact.path("affected_stores").asInt()).isOne();
        assertThat(ok(detail(member),8).at("/grants/0/use_node_ids/0").asText()).isEqualTo(dept.toString());
        ok(revoke(id,2),9);
        assertThat(give(member, inherited)).isNotEqualTo(id);
    }

    @Test
    void onlyAdminCanDefineOrInspectHoldersAndDelegateMustCoverOldAndNewScope() throws Exception {
        UUID source = create("受托人", domain(IAM,"ORG_SUBTREE","grant.assign","grant.revoke","member.read","role.read"));
        UUID scoped = create("分店", domain(product,"ASSIGNED_STORES","task.read"));
        UUID global = create("全企", domain(product,"TENANT","task.all"));
        error(allow(source,global,1),403,"ACCESS_DENIED");
        ok(allow(source,scoped,1),5);
        error(write(put(rolesPath+"/"+scoped+"/domains/"+product),domain(product,"TENANT","task.read"))
                .header(REV,1),403,"ACCESS_DENIED");
        UUID delegate = personal("受托人");
        link(delegate,"MANAGE",hq);
        link(member,"BELONG",a);
        error(assign(delegate,grant(source,IAM),UUID.randomUUID()),400,"INVALID_REQUEST");
        String input = JSON.writeValueAsString(Map.of("role_id",source,"product_id",IAM,
                "use_node_ids",List.of(),"assign_node_ids",List.of(east)));
        give(delegate,input);
        UUID outside = give(member,grant(scoped,product,b));
        UUID another = personal("兼职");
        link(another,"BELONG",b);
        give(another,grant(scoped,product,b));
        jdbc.update("UPDATE iam_account_tenant SET status='DISABLED' WHERE id=?",another);
        String holders = rolesPath+"/"+scoped+"/holders";
        assertThat(ok(read(holders),8).get("items").size()).isEqualTo(2);
        asDelegate(delegate,source,Set.of(hq));
        error(read(holders),403,"ACCESS_DENIED");
        error(allow(source,global,2),403,"ACCESS_DENIED");
        error(write(patch(rolesPath+"/"+source),"{\"status\":\"DISABLED\"}").header(REV,2),403,"ACCESS_DENIED");
        error(assign(delegate,grant(scoped,product,a),UUID.randomUUID()),403,"ACCESS_DENIED");
        error(assign(member,grant(global,product),UUID.randomUUID()),403,"ACCESS_DENIED");
        error(revoke(outside,1),403,"ACCESS_DENIED");
        error(write(put(base+"/grants/"+outside),JSON.writeValueAsString(Map.of("use_node_ids",List.of(a))))
                .header(REV,1),403,"ACCESS_DENIED");
        assertThat(ok(detail(member),8).get("grants").isEmpty()).isTrue();
        UUID inside = personal("店员");
        link(inside,"BELONG",a);
        error(assign(inside,grant(scoped,product,b),UUID.randomUUID()),403,"ACCESS_DENIED");
        UUID grant = give(inside,grant(scoped,product,a));
        ok(revoke(grant,1),10);
    }

    private void asDelegate(UUID who, UUID selected, Set<UUID> visible) {
        actor = new Actor(jdbc.queryForObject("SELECT account_id FROM iam_account_tenant WHERE id=?", UUID.class, who), who, tenant);
        role = selected;
        roots = visible;
    }

    @Test
    void tenantDelegationAndSuspension() throws Exception {
        UUID source = create("全企受托", domain(IAM,"TENANT","grant.assign","grant.revoke"));
        UUID global = create("全企",domain(product,"TENANT","task.all"));
        ok(allow(source,global,1),4);
        UUID delegate = personal("受托人");
        give(delegate,grant(source,IAM));
        link(member,"BELONG",a);
        Actor admin = actor;
        asDelegate(delegate,source,Set.of(hq));
        UUID id = give(member,grant(global,product));
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?",tenant);
        error(assign(member,grant(global,product),UUID.randomUUID()),403,"PRODUCT_NOT_SUBSCRIBED");
        ok(revoke(id,1),7);
        actor=admin;
        role=null;
        String path=rolesPath+"/"+global;
        ok(write(patch(path),"{\"status\":\"DISABLED\"}").header(REV,1),8);
        error(write(patch(path),"{\"status\":\"ACTIVE\"}").header(REV,2),403,"PRODUCT_NOT_SUBSCRIBED");
    }

    @Test
    void nodeAndAffiliationSamplesTrackInheritedAndExplicitGrantsSeparately() throws Exception {
        UUID branch = create("管辖", domain(product, "ORG_SUBTREE", "task.create"));
        UUID fixed = create("代班", domain(product, "ASSIGNED_STORES", "task.read"));
        link(member, "MANAGE", east);
        give(member, grant(branch, product));
        UUID other = personal("代班人");
        UUID temporary = give(other, grant(fixed, product, a));
        var change = ok(preview("AFFILIATIONS", member, body(List.of(), List.of(west))), 5);
        assertThat(change.at("/affected_samples/0/role_ids/0").asText()).isEqualTo(branch.toString());
        var move = ok(preview("NODE", a, JSON.writeValueAsString(Map.of("parent_id", west))), 5);
        assertThat(move.has("targets")).isFalse();
        assertThat(move.path("affected_members").asLong()).isOne();
        assertThat(move.at("/affected_samples/0/role_ids/0").asText()).isEqualTo(branch.toString());
        String suspend = "{\"status\":\"DISABLED\"}";
        var impact = ok(preview("NODE", east, suspend), 5);
        assertThat(impact.path("affected_members").asLong()).isEqualTo(2);
        assertThat(impact.get("affected_samples").toString()).contains(branch.toString(), fixed.toString());
        ok(revoke(temporary, 1), 6);
        assertThat(ok(preview("NODE", east, suspend), 6).path("affected_members").asInt()).isOne();
    }

    @Test
    void sharedRoleCountsEachHolderOnceAndRestrictsPreviewAndPagination() throws Exception {
        UUID shared = create("多域", domain(product, "TENANT", "task.all") + "," + domain(IAM, "TENANT", "role.read"));
        String holders = rolesPath + "/" + shared + "/holders";
        give(member, grant(shared, IAM));
        give(member, grant(shared, product));
        for (int i = 0; i < 20; i++) give(personal("同名"), grant(shared, product));
        var first = ok(read(holders).param("limit", "20"), 24);
        assertThat(first.get("items").size()).isEqualTo(20);
        var last = ok(read(holders).param("limit", "20").param("cursor", first.get("next_cursor").asText()), 24);
        assertThat(last.get("items").size()).isOne();
        assertThat(ok(read(holders).param("product_id", IAM.toString()), 24).get("items").size()).isOne();
        var impact = ok(preview("ROLE_STATUS", shared, "{\"status\":\"DISABLED\"}"), 24);
        assertThat(impact.get("affected_samples").size()).isEqualTo(20);
        assertThat(impact.get("affected_members").asInt()).isEqualTo(21);
        assertThat(impact.get("affected_stores").asInt()).isEqualTo(2);
        error(write(patch(rolesPath + "/" + shared), "{\"status\":\"DISABLED\"}")
                .header(REV, 1).header("X-Policy-Revision", 23), 409, "VERSION_CONFLICT");
        assertThat(ok(read(rolesPath + "/" + shared), 24).get("status").asText()).isEqualTo("ACTIVE");
        ok(write(patch(rolesPath + "/" + shared), "{\"status\":\"DISABLED\"}")
                .header(REV, 1).header("X-Policy-Revision", 24), 25);
        assertThat(jdbc.queryForObject("""
                SELECT affected_summary->>'affected_members'='21' AND affected_summary->>'affected_domains'='22'
                       AND jsonb_array_length(affected_summary->'affected_targets')=22
                FROM iam_audit_log WHERE tenant_id=? AND target=? AND action='role.update' AND result='SUCCESS'
                """, Boolean.class, tenant, shared.toString())).isTrue();
    }

    @Test
    void sharedRoleAuditPreservesAllTargetsAcrossPages() throws Exception {
        UUID shared = create("全员", domain(product, "TENANT", "task.all"));
        List<UUID> holders = jdbc.queryForList("""
                WITH people AS (
                    INSERT INTO iam_account(phone,display_name,account_type)
                    SELECT '186'||lpad(i::text,8,'0'),'Holder','PERSONAL' FROM generate_series(1,201) i
                    RETURNING account_id
                ), members AS (
                    INSERT INTO iam_account_tenant(tenant_id,account_id) SELECT ?,account_id FROM people
                    RETURNING tenant_id,id
                )
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id)
                SELECT tenant_id,id,?,? FROM members RETURNING membership_id
                """, UUID.class, tenant, shared, product);
        ok(write(patch(rolesPath + "/" + shared), "{\"status\":\"DISABLED\"}").header(REV, 1), 3);
        String requestId = jdbc.queryForObject("""
                SELECT request_id FROM iam_audit_log WHERE tenant_id=? AND target=? AND action='role.update'
                    AND result='SUCCESS' AND affected_summary->>'affected_domains'='201'
                """, String.class, tenant, shared.toString());
        assertThat(jdbc.queryForList("""
                SELECT (entry->>'membership_id')::uuid FROM iam_audit_log a,
                    jsonb_array_elements(a.affected_summary->'affected_targets') entry
                WHERE a.request_id=? AND a.target=? AND entry->>'product_id'=?
                """, UUID.class, requestId, shared.toString(), product.toString()))
                .containsExactlyInAnyOrderElementsOf(holders);
    }

    @Test
    void adminOnlyActionsAreIndependentOfDelegatedPermissionsAndBuiltinIsImmutable() throws Exception {
        permissions = Set.of("role.create", "role.holders", "role.update", "role.domain");
        UUID id = create("新角色", domain(product, "OWN_STORES", "task.read"));
        String path = rolesPath + "/" + id;
        assertThat(ok(read(path + "/holders"), 2).get("items").isEmpty()).isTrue();
        error(read(path), 403, "ACCESS_DENIED");
        jdbc.update("""
                UPDATE iam_access_role SET kind='BUILTIN',builtin_product_id=?,builtin_template_code='STAFF'
                WHERE id=?
                """, product, id);
        error(write(patch(path), "{\"status\":\"DISABLED\"}").header(REV, 1), 403, "ACCESS_DENIED");
        error(write(put(path + "/domains/" + product), domain(product,"OWN_STORES")).header(REV, 1),
                403, "ACCESS_DENIED");
        assertThat(policy()).isEqualTo(2);
    }

    @Test
    void structuralAndDomainChangesOnlyBumpAffectedMembershipProductPairs(
            @org.springframework.beans.factory.annotation.Autowired org.springframework.data.redis.core.StringRedisTemplate redis)
            throws Exception {
        UUID second = product();
        UUID role = create("督导与店长",domain(product,"ORG_SUBTREE","task.create") + ","
                + domain(second,"OWN_STORES","task.read"));
        link(member,"MANAGE",east);
        link(member,"BELONG",a);
        give(member,grant(role,product));
        give(member,grant(role,second));
        var workspace = new com.iam.org.command.NodeCommandService.Workspace(actor,"1",action -> roots);
        java.util.function.Function<UUID,Long> version = p -> jdbc.queryForObject("""
                SELECT authz_version FROM iam_authz_state WHERE tenant_id=? AND membership_id=? AND product_id=?
                """,Long.class,tenant,member,p);
        String structure = "iam:org:authz:" + tenant;
        var rename = com.iam.org.command.NodeChange.edit(JSON.readTree("{\"name\":\"新名称\"}"));
        var first = new com.iam.audit.v2.CommandAudit.Request(UUID.randomUUID(),actor,rename.action(),a,null);
        commands.write(workspace,first,rename,1L,null);
        assertThat(redis.opsForValue().get(structure)).isNull();
        assertThat(version.apply(product)).isEqualTo(2);
        var move = com.iam.org.command.NodeChange.edit(JSON.valueToTree(Map.of("parent_id",west)));
        var next = new com.iam.audit.v2.CommandAudit.Request(UUID.randomUUID(),actor,move.action(),a,null);
        commands.write(workspace,next,move,2L,null);
        assertThat(redis.opsForValue().get(structure)).isEqualTo("2");
        assertThat(version.apply(product)).isEqualTo(3);
        assertThat(version.apply(second)).isEqualTo(2);
        ok(write(put(rolesPath+"/"+role+"/domains/"+second),domain(second,"OWN_STORES")).header(REV,1),6);
        assertThat(version.apply(second)).isEqualTo(3);
        assertThat(version.apply(product)).isEqualTo(3);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_auth_state_guard WHERE state_key LIKE ?",
                Integer.class,"%"+tenant+"%")).isZero();
    }

    @Test
    void q28ConcurrentLastSlotReplayAndRelease() throws Exception {
        UUID other = product();
        UUID management = create("查看",domain(IAM,"TENANT","role.read"));
        give(member,grant(management,IAM));
        UUID first = create("甲",domain(product,"OWN_STORES","task.read"));
        UUID second = create("乙",domain(product,"OWN_STORES","task.read"));
        jdbc.update("""
                WITH roles AS (
                  INSERT INTO iam_access_role(tenant_id,kind,name,status)
                  SELECT ?,'CUSTOM','R'||i,'DISABLED' FROM generate_series(1,198) i RETURNING tenant_id,id
                ), domains AS (
                  INSERT INTO iam_role_domain(tenant_id,role_id,product_id,scope_type)
                  SELECT tenant_id,id,?,'OWN_STORES' FROM roles RETURNING tenant_id,role_id,product_id
                )
                INSERT INTO iam_member_grant(tenant_id,membership_id,role_id,product_id)
                SELECT tenant_id,?,role_id,product_id FROM domains
                """,tenant,other,member);
        jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE product_id=?",other);
        var bodies=List.of(grant(first,product),grant(second,product));
        var keys=List.of(UUID.randomUUID(),UUID.randomUUID());
        var start=new CountDownLatch(1);
        int winner;
        try (var pool=Executors.newFixedThreadPool(2)) {
            var calls=List.of(0,1).stream().map(i -> pool.submit(() -> {
                start.await();
                return mvc.perform(assign(member,bodies.get(i),keys.get(i))).andReturn().getResponse().getStatus();
            })).toList();
            start.countDown();
            var codes=List.of(calls.get(0).get(15,TimeUnit.SECONDS),calls.get(1).get(15,TimeUnit.SECONDS));
            assertThat(codes).containsExactlyInAnyOrder(200,409);
            winner=codes.indexOf(200);
        }
        assertThat(ok(detail(member),6).get("grants").size()).isEqualTo(200);
        UUID id=resource(ok(assign(member,bodies.get(winner),keys.get(winner)),6));
        int loser=1-winner;
        error(assign(member,bodies.get(loser),keys.get(loser)),409,"REQUEST_CONFLICT");
        error(preview("GRANT_CREATE",member,bodies.get(loser)),409,"REQUEST_CONFLICT");
        ok(revoke(id,1),7);
        ok(assign(member,bodies.get(loser),keys.get(loser)),8);
        assertThat(ok(detail(member),8).get("grants").size()).isEqualTo(200);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_member_grant WHERE tenant_id=?",Integer.class,tenant)).isEqualTo(201);
    }

    @Test
    void onlyBusinessProductsCanUseSelfAndLegacyManagementIsRevocable() throws Exception {
        var bad = domain(IAM,"SELF","member.read","grant.assign");
        var body = JSON.writeValueAsString(Map.of("name","仅本人管理","domains",List.of(JSON.readTree(bad))));
        error(write(post(rolesPath),body).header(KEY,UUID.randomUUID()),400,"INVALID_REQUEST");
        UUID personal = create("业务本人",domain(product,"SELF","task.read"));
        give(member,grant(personal,product));
        UUID legacy = create("受托管理",domain(IAM,"OWN_STORES","member.read","grant.assign"));
        error(write(put(rolesPath+"/"+legacy+"/domains/"+IAM),bad).header(REV,1),400,"INVALID_REQUEST");
        link(member,"BELONG",a);
        String input = JSON.writeValueAsString(Map.of("role_id",legacy,"product_id",IAM,
                "use_node_ids",List.of(),"assign_node_ids",List.of(a)));
        UUID existing = give(member,input);
        jdbc.update("UPDATE iam_role_domain SET scope_type='SELF' WHERE role_id=?",legacy);
        var another = personal("另一名成员");
        link(another,"BELONG",a);
        error(assign(another,input,UUID.randomUUID()),400,"INVALID_REQUEST");
        error(allow(legacy,personal,1),403,"ACCESS_DENIED");
        ok(write(patch(rolesPath+"/"+legacy),"{\"status\":\"DISABLED\"}").header(REV,1),policy()+1);
        ok(revoke(existing,1),policy()+1);
    }
}
