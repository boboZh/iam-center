package com.iam.rbac.runtime;

import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.v2.CommandConflict;
import com.iam.org.affiliation.MemberCursor;
import com.iam.org.query.NodeQueryService;
import com.iam.org.query.NodeQueryService.Node;
import com.iam.org.query.NodeQueryService.StaleCursor;
import com.iam.rbac.runtime.RuntimeGrants.Domain;
import com.iam.rbac.runtime.RuntimeGrants.Grant;
import com.iam.token.AuthStateLookup;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class RuntimeQueries {
    private final JdbcTemplate jdbc;
    private final RuntimeGrants grants;
    private final NodeQueryService nodes;
    private final AuthStateLookup lookup;
    private final MemberCursor<Object[]> cursors;

    public RuntimeQueries(JdbcTemplate jdbc, RuntimeGrants grants, NodeQueryService nodes,
                          AuthStateLookup lookup, Clock clock) {
        this.jdbc = jdbc;
        this.grants = grants;
        this.nodes = nodes;
        this.lookup = lookup;
        this.cursors = new MemberCursor<>(clock,"iam:runtime:v2");
    }

    private record Actor(UUID member, String client, long version) {}
    private record View(String kind, UUID id, String name) {}
    private record Page(UUID after, int limit, Object[] binding) {}

    /** 调用入口已在本事务快照内核验证书、租户和订阅。 */
    public Object execute(String service, UUID tenant, String product, String route, RuntimeInput request) {
        var domain = grants.domain(tenant,product);
        if (route.equals("directory")) return directory(domain,service,request);
        if (route.equals("jobs/check")) return job(domain,request);
        if (route.equals("candidates") || route.equals("eligibility"))
            return candidates(domain,service,product,route,request);

        Actor actor = verify(domain,product,request);
        List<String> codes = request.has("operations") ? request.operations("operations")
                : request.has("operation") ? List.of(request.text("operation")) : List.of();
        var available = grants.read(domain,actor.member(),codes);
        if (available.stream().anyMatch(g -> g.type().equals("ORG_SUBTREE") && g.roots().size()>1))
            available = normalize(domain,available);
        if (route.equals("roles")) {
            var page = page(service,domain,route,request,actor.version());
            int start = 0;
            if (page.after()!=null) {
                while (start<available.size() && !available.get(start).id().equals(page.after())) start++;
                if (start==available.size()) throw new StaleCursor();
                start++;
            }
            var result = versions(domain,actor.version());
            var items = trim(result,page,available.subList(start,available.size()),Grant::id);
            result.put("items",items.stream().map(g -> Map.of("role_id",g.role(),"grant_id",g.id(),
                    "name",g.name(),"scope_type",g.type(),"can_use_tenant_view",g.tenantView())).toList());
            return result;
        }
        RuntimeInput selection = request.has("context") ? request.child("context") : request;
        Grant grant = selected(available,selection);
        if (route.equals("nodes")) return nodes(domain,service,request,grant);
        View view = selection.has("view") ? view(domain,grant,selection.child("view")) : null;
        if (route.equals("context")) {
            var result = versions(domain,actor.version());
            result.put("valid",true);
            result.put("binding",Map.of("role_id",grant.role(),"grant_id",grant.id()));
            if (view!=null) result.put("view_name",view.name());
            return result;
        }
        var kinds = grants.operations(domain,codes,actor.client(),false);
        String purpose = request.text("purpose");
        if (route.equals("scope")) return scope(domain,grant,view,codes.getFirst(),kinds,purpose);
        var targets = request.ids("store_ids");
        var stores = stores(domain,grant,view,targets,purpose);
        if (route.equals("check"))
            return decision(domain,grant,view.kind(),codes,kinds,targets,stores.size());
        String code = codes.getFirst();
        if (!grant.permits(code,kinds.get(code),view.kind(),false)) throw denied();
        if (route.equals("stores/batch"))
            return Map.of("items",stores,"org_authz_version",domain.structure(),"org_directory_version",domain.directory());
        var result = versions(domain,actor.version());
        result.put("included",stores.stream().map(Node::id).toList());
        result.put("restriction",grant.restriction());
        return result;
    }

    // 同一管辖分支内同时选择父子节点仍为一支，不能据此开启并集视角。
    private List<Grant> normalize(Domain d, List<Grant> available) {
        var ids = available.stream().filter(g -> g.type().equals("ORG_SUBTREE") && g.roots().size()>1)
                .flatMap(g -> g.roots().stream()).distinct().toList();
        var tree = nodes.details(d.tenant(),Set.of(d.hq()),ids);
        return available.stream().map(grant -> {
            if (!grant.type().equals("ORG_SUBTREE") || grant.roots().size()<2) return grant;
            var roots = grant.roots().stream().filter(id -> tree.containsKey(id)
                    && tree.get(id).ancestorPath().stream().noneMatch(a -> grant.roots().contains(a.id())))
                    .collect(java.util.stream.Collectors.toUnmodifiableSet());
            return new Grant(grant.role(),grant.name(),grant.id(),grant.type(),
                    roots,grant.permissions(),grant.version());
        }).toList();
    }

    private Actor verify(Domain d, String product, RuntimeInput input) {
        var subject = input.child("subject");
        var member = subject.id("membership_id");
        var sid = subject.id("sid");
        var state = lookup.verifySession(d.tenant(),d.product(),product,subject.id("account_id"),member,
                subject.text("client_id"),sid);
        if (input.has("authz_version") && state.authzVersion()!=input.version("authz_version"))
            throw new BusinessException(ErrorCode.REAUTH_REQUIRED);
        if (input.has("org_authz_version") && state.orgAuthzVersion()!=input.version("org_authz_version"))
            throw new CommandConflict(CommandConflict.Code.VERSION_CONFLICT);
        String client = jdbc.queryForObject("SELECT client_type FROM iam_refresh_session WHERE session_id=?",String.class,sid);
        return new Actor(member,client,state.authzVersion());
    }

    private static BusinessException denied() { return new BusinessException(ErrorCode.ACCESS_DENIED); }

    private static Grant selected(List<Grant> grants, RuntimeInput selection) {
        UUID role = selection.id("role_id");
        UUID grant = selection.optionalId("grant_id");
        return grants.stream().filter(g -> g.role().equals(role) && (grant==null || grant.equals(g.id())))
                .findFirst().orElseThrow(RuntimeQueries::denied);
    }

    private View view(Domain d, Grant grant, RuntimeInput input) {
        String kind = input.text("kind");
        if (kind.equals("TENANT")) {
            if (!grant.tenantView()) throw denied();
            return new View(kind,null,grant.tenant() ? "全企业" : "全部获准范围");
        }
        UUID id = input.id("id");
        var node = nodes.details(d.tenant(),grant.roots(),List.of(id)).get(id);
        if (node==null || kind.equals("STORE")!=node.kind().equals("STORE")) throw denied();
        return new View(kind,id,node.name());
    }

    private static Map<String,Object> versions(Domain d, long version) {
        var result = new HashMap<String,Object>();
        result.put("org_authz_version",d.structure());
        result.put("authz_version",version);
        return result;
    }

    // 字段顺序不属于游标条件。数组顺序保留，避免改变批量请求的目标顺序。
    private static Object ordered(JsonNode value) {
        if (!(value instanceof ObjectNode object)) return value;
        var keys = new java.util.TreeMap<String,Object>();
        object.fields().forEachRemaining(entry -> keys.put(entry.getKey(),ordered(entry.getValue())));
        return keys;
    }

    private Page page(String service, Domain domain, String route, RuntimeInput input, long version) {
        var filters = input.body().deepCopy();
        filters.remove("cursor");
        if (route.equals("directory")) filters.remove("org_directory_version");
        Object[] binding = {service,domain,route,version,ordered(filters)};
        return new Page(input.has("cursor") ? cursors.read(input.text("cursor"),binding) : null,
                input.limit(route.equals("directory") ? 100 : 30),binding);
    }

    private <T> List<T> trim(Map<String,Object> result, Page page, List<T> items, Function<T,UUID> id) {
        if (items.size()<=page.limit()) return items;
        var slice = items.subList(0,page.limit());
        result.put("next_cursor",cursors.issue(id.apply(slice.getLast()),page.binding()));
        return slice;
    }

    private Object directory(Domain d, String service, RuntimeInput input) {
        long since = input.version("since_directory_version");
        if (since>d.directory() || input.has("org_directory_version") && input.version("org_directory_version")!=d.directory())
            throw new StaleCursor();
        var page = page(service,d,"directory",input,0);
        var ids = jdbc.queryForList("""
                SELECT id FROM iam_org_node WHERE tenant_id=? AND directory_version>?
                  AND (?::uuid IS NULL OR id>?) ORDER BY id LIMIT ?
                """,UUID.class,d.tenant(),since,page.after(),page.after(),page.limit()+1);
        return nodePage(d,page,Set.of(d.hq()),ids);
    }

    private Object nodes(Domain d, String service, RuntimeInput input, Grant grant) {
        var page = page(service,d,"nodes",input,grant.version());
        UUID parent = input.optionalId("parent_id");
        String purpose = input.text("purpose");
        if (parent!=null && !usable(nodes.details(d.tenant(),grant.roots(),List.of(parent)).get(parent),purpose))
            throw new BusinessException(ErrorCode.NOT_FOUND);
        var filter = new NodeQueryService.Filter(parent,input.text("query"),input.text("kind"),null,page.limit());
        return nodePage(d,page,grant.roots(),nodes.pageIds(d.tenant(),grant.roots(),filter,page.after(),purpose));
    }

    private Object nodePage(Domain d, Page page, Set<UUID> roots, List<UUID> ids) {
        var result = new HashMap<String,Object>();
        ids = trim(result,page,ids,Function.identity());
        var found = nodes.details(d.tenant(),roots,ids);
        result.put("items",ids.stream().map(found::get).toList());
        result.put("org_authz_version",d.structure());
        result.put("org_directory_version",d.directory());
        return result;
    }

    private static boolean usable(Node node, String purpose) {
        return node!=null && switch (purpose) {
            case "NEW" -> node.effectiveStatus().equals("ACTIVE");
            case "OPEN" -> !node.effectiveStatus().equals("ARCHIVED");
            case "HISTORY" -> true;
            default -> false;
        };
    }

    private List<Node> stores(Domain d, Grant grant, View view, List<UUID> ids, String purpose) {
        var found = nodes.details(d.tenant(),grant.roots(),ids);
        return ids.stream().map(found::get).filter(n -> usable(n,purpose) && n.kind().equals("STORE"))
                .filter(n -> view==null || view.id()==null || n.id().equals(view.id())
                        || n.ancestorPath().stream().anyMatch(a -> a.id().equals(view.id()))).toList();
    }

    private Object scope(Domain d, Grant grant, View view, String code, Map<String,String> kinds, String purpose) {
        var result = versions(d,grant.version());
        result.put("max_age_seconds",0);
        result.put("allowed",false);
        result.put("restriction","DENY");
        result.put("mode","NONE");
        if (!grant.permits(code,kinds.get(code),view.kind(),false)) return result;
        if (grant.tenant() && view.id()==null) result.put("mode","ALL_TENANT");
        else {
            var ids = view.id()==null ? List.copyOf(grant.roots()) : List.of(view.id());
            var found = nodes.details(d.tenant(),grant.roots(),ids);
            var allowed = ids.stream().filter(id -> usable(found.get(id),purpose)).sorted().toList();
            if (allowed.isEmpty()) return result;
            boolean subtree = grant.subtree() && !view.kind().equals("STORE");
            if (allowed.size()>200) result.put("mode","FILTER_REQUIRED");
            else {
                result.put("mode",subtree ? "SUBTREE_ROOTS" : "STORE_IDS");
                result.put(subtree ? "root_node_ids" : "store_ids",allowed);
            }
        }
        result.put("restriction",grant.restriction());
        result.put("allowed",true);
        return result;
    }

    private Object decision(Domain d, Grant grant, String view, List<String> codes, Map<String,String> kinds,
                            List<UUID> targets, int covered) {
        var result = versions(d,grant.version());
        boolean all = true;
        var items = new ArrayList<Map<String,Object>>();
        for (String code : codes) {
            boolean ok = targets.size()==covered && grant.permits(code,kinds.get(code),view,targets.isEmpty());
            all &= ok;
            items.add(Map.of("operation",code,"allowed",ok,"restriction",ok ? grant.restriction() : "DENY"));
        }
        result.put("operation_results",items);
        result.put("allowed",all);
        result.put("restriction",all ? grant.restriction() : "DENY");
        result.put("max_age_seconds",0);
        return result;
    }

    private Object job(Domain d, RuntimeInput input) {
        var codes = input.operations("operations");
        var grant = selected(grants.read(d,input.id("membership_id"),codes),input.child("binding"));
        var targets = input.ids("store_ids");
        var stores = stores(d,grant,null,targets,input.text("purpose"));
        return decision(d,grant,"TENANT",codes,grants.operations(d,codes,null,false),targets,stores.size());
    }

    private Object candidates(Domain d, String service, String product, String route, RuntimeInput input) {
        var ids = input.ids("store_ids");
        String purpose = input.text("purpose");
        long version = 0;
        if (input.has("operator")) {
            var op = input.child("operator");
            var actor = verify(d,product,op);
            version = actor.version();
            String code = op.text("operation");
            var selection = op.child("context");
            var grant = selected(normalize(d,grants.read(d,actor.member(),List.of(code))),selection);
            var view = view(d,grant,selection.child("view"));
            var kind = grants.operations(d,List.of(code),actor.client(),false).get(code);
            if (!grant.permits(code,kind,view.kind(),ids.isEmpty())
                    || stores(d,grant,view,ids,purpose).size()!=ids.size()) throw denied();
        }
        boolean batch = route.equals("eligibility");
        var page = page(service,d,route,input,version);
        var required = input.operations("required_operations");
        var kinds = grants.operations(d,required,null,true);
        var requested = input.ids("membership_ids");
        grants.checkRequestedMembers(d,requested);
        var targets = nodes.details(d.tenant(),Set.of(d.hq()),ids);
        Map<UUID,String> matches = Map.of();
        if (kinds.size()==required.size() && ids.stream().allMatch(id ->
                usable(targets.get(id),purpose) && targets.get(id).kind().equals("STORE"))) {
            matches = grants.candidates(d,kinds,input.text("candidate_scope").equals("ALLOW_SELF"),ids,
                    requested,page.after(),batch ? requested.size() : page.limit()+1);
        }
        return candidateResult(d,page,batch,requested,matches);
    }

    private Object candidateResult(Domain d, Page page, boolean batch, List<UUID> requested, Map<UUID,String> matches) {
        var result = new HashMap<String,Object>();
        result.put("org_authz_version",d.structure());
        if (batch) {
            result.put("items",requested.stream().map(id -> Map.of("membership_id",id,"eligible",matches.containsKey(id))).toList());
        } else {
            var items = trim(result,page,List.copyOf(matches.keySet()),Function.identity());
            result.put("items",items.stream().map(id -> Map.of("membership_id",id,"display_name",matches.get(id))).toList());
        }
        return result;
    }
}
