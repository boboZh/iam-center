"""Validate the V2 design only. No live network or database is required."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import re

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parent
SPEC = yaml.safe_load((ROOT / "openapi.yaml").read_text())
SCHEMAS = SPEC["components"]["schemas"]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def validate_routes():
    validate(SPEC)
    ids = set()
    read_only_posts = {"previewImpact", "batchNodes"}
    create_ops = {"createNode", "createGrant", "createRole"}
    revision_ops = {"changeNode", "editGrant", "revokeGrant", "updateRole", "saveRoleDomain", "saveDelegation"}
    for path, methods in SPEC["paths"].items():
        check("/join" not in path and "/applications" not in path, f"Deferred M3 route present: {path}")
        for verb, route in methods.items():
            op = route["operationId"]
            check(op not in ids, op)
            ids.add(op)
            check(bool(route["security"]), op)
            if path.startswith("/internal/"):
                scheme = "Publisher" if path.startswith("/internal/publisher/") else "Service"
                check(route["security"] == [{scheme: []}], op)
                check(SPEC["components"]["securitySchemes"][scheme]["type"] == "mutualTLS", op)
            check(verb != "delete", op)
            if path.startswith("/api/v2/tenants/") and verb != "get" and op not in read_only_posts:
                params = {p.get("$ref", "").split("/")[-1] for p in route["parameters"]}
                check({"Context", "OptionalPolicy", "Csrf"} <= params, op)
                if op in create_ops:
                    check("Key" in params, op)
                if op in revision_ops:
                    check("Revision" in params, op)
    search_nodes = SPEC["paths"]["/internal/iam/v2/tenants/{tenant_id}/nodes"]["post"]
    search_body = search_nodes["requestBody"]["content"]["application/json"]["schema"]
    search_purpose = search_body["properties"]["purpose"]
    check("purpose" in search_body["required"] and search_purpose["type"] == "string"
          and "default" not in search_purpose and set(search_purpose["enum"]) == {"NEW", "OPEN", "HISTORY"},
          "searchNodes must require purpose without default")
    search_validator = Draft202012Validator(
        {"components": SPEC["components"], **search_body}, format_checker=FormatChecker()
    )
    sample_id = "11111111-1111-4111-8111-111111111111"
    search_sample = {
        "subject": {"account_id": sample_id, "membership_id": sample_id, "client_id": "cli_demo", "sid": sample_id},
        "role_id": sample_id, "org_authz_version": 1, "authz_version": 1,
    }
    check(all(search_validator.is_valid({**search_sample, "purpose": p}) for p in ("NEW", "OPEN", "HISTORY")),
          "searchNodes must accept NEW/OPEN/HISTORY")
    check(not search_validator.is_valid(search_sample), "searchNodes must reject omitted purpose")
    get_nodes = SPEC["paths"]["/api/v2/me/nodes"]["get"]
    get_purpose = next(p for p in get_nodes["parameters"] if p.get("name") == "purpose")
    check(get_purpose.get("required") is True and get_purpose["schema"]["type"] == "string"
          and "default" not in get_purpose["schema"]
          and set(get_purpose["schema"]["enum"]) == {"NEW", "OPEN", "HISTORY"},
          "getNodes must require purpose without default")
    print(f"OpenAPI OK: {len(ids)} operations, {len(SCHEMAS)} schemas")


def matches(name, value):
    definition = {"components": SPEC["components"], "$ref": "#/components/schemas/" + name}
    validator = Draft202012Validator(definition, format_checker=FormatChecker())
    return validator.is_valid(value)


def validate_examples():
    doc = (ROOT / "03-contract.md").read_text()
    examples = re.findall(r"<!-- schema: (\w+) -->\n~~~json\n(.*?)\n~~~", doc, re.S)
    check(len(examples) == doc.count("~~~json"), "Undeclared JSON example")
    values = {}
    for name, raw in examples:
        value = json.loads(raw)
        check(matches(name, value), "Invalid example: " + name)
        values[name] = value
    store = values["NewNode"]
    node = values["Node"]
    uid = values["Profile"]["account_id"]
    no_dates = {"planned_opening_date": None, "actual_opening_date": None}
    region = {"kind": "REGION", "name": "东区", "parent_id": store["parent_id"]}
    hq = {"id": uid, "kind": "HQ", "name": "总部", "status": "ACTIVE", "effective_status": "ACTIVE", "revision": 1}
    valid = [
        ("NewNode", {k: v for k, v in store.items() if k != "planned_opening_date"}),
        ("NewNode", region),
        ("EditNode", no_dates),
        ("EditNode", {"address": None}),
        ("EditNode", {"lifecycle_stage": "REGULAR"}),
        ("Node", {**node, **no_dates, "address": None}),
        ("Node", hq),
        ("NodePage", {"items": [node], "org_authz_version": 3}),
        ("Delegation", {"assignable_roles": []}),
        ("GrantInput", {"role_id": uid, "product_id": uid, "use_node_ids": []}),
        ("GrantNodes", {"use_node_ids": [uid]}),
        ("ScopeDescriptor", {"allowed": True, "mode": "ALL_TENANT", "restriction": "NONE",
                             "org_authz_version": 1, "authz_version": 1, "max_age_seconds": 15}),
        ("ScopeDescriptor", {"allowed": True, "mode": "STORE_IDS", "restriction": "SELF", "store_ids": [uid],
                             "org_authz_version": 1, "authz_version": 1, "max_age_seconds": 15}),
        ("ScopeDescriptor", {"allowed": False, "mode": "NONE", "restriction": "DENY",
                             "org_authz_version": 1, "authz_version": 1, "max_age_seconds": 0}),
        ("WorkspaceState", {"entry": "TENANT_ADMIN", "tenant_id": uid, "tenant_name": "企业甲",
                            "context_version": "1", "available_actions": ["org.read"]}),
        ("WorkspaceState", {"entry": "DELEGATE", "tenant_id": uid, "tenant_name": "企业甲",
                            "role_id": uid, "role_name": "门店管理员", "context_version": "2",
                            "available_actions": ["grant.assign"]}),
    ]
    director = values["TemplateInput"]
    check(director["template_code"] == "DIRECTOR" and director["scope_type"] == "ORG_SUBTREE",
          "Store director must follow managed branches")
    codes = director["permission_codes"]
    check(len(codes) == 26 and "inspection.received.read" in codes and "inspection.create" not in codes,
          "Director template must preserve the 26 operations, including handover but not inspection creation")
    grant = values["GrantInput"]
    check(grant["use_node_ids"] == [], "Director example must inherit MANAGE without explicit roots")
    valid.append(("GrantInput", {**grant, "use_node_ids": [uid]}))
    query = values["CandidateQuery"]
    batch = values["CandidateBatch"]
    check(query["candidate_scope"] == "ALLOW_SELF", "Expected personal assignment example")
    check({k: v for k, v in batch.items() if k != "membership_ids"} == query,
          "Candidate examples must use the same criteria")
    candidate_bad = [("CandidateBatch", query)]
    for endpoint, name in (("candidates", "CandidateQuery"), ("eligibility", "CandidateBatch")):
        route = SPEC["paths"]["/internal/iam/v2/tenants/{tenant_id}/" + endpoint]["post"]
        body = route["requestBody"]["content"]["application/json"]["schema"]
        check(body["$ref"] == "#/components/schemas/" + name, endpoint)
        prop = SCHEMAS[name]["properties"]["candidate_scope"]
        check(prop["type"] == "string" and "default" not in prop
              and set(prop["enum"]) == {"ALLOW_SELF", "EXCLUDE_SELF"}, name)
        example = values[name]
        job = {k: v for k, v in example.items() if k != "operator"}
        valid.extend([
            (name, {**example, "candidate_scope": "EXCLUDE_SELF"}),
            (name, {**job, "job_purpose": "NOTIFY"}),
        ])
        candidate_bad.extend([
            (name, {k: v for k, v in example.items() if k != "candidate_scope"}),
            (name, {**example, "allow_self_scope": True}),
            (name, {**example, "exclude_self": False}),
            (name, {**example, "job_purpose": "NOTIFY"}),
            (name, job),
        ])
        candidate_bad.extend((name, {**example, "candidate_scope": value})
                             for value in (None, False, "", "UNKNOWN"))
    for name, value in valid:
        check(matches(name, value), "Unexpected rejection: " + name)
    decision_bad = deepcopy(values["Decision"])
    decision_bad["allowed"] = True
    bad = [
        ("Profile", {**values["Profile"], key: []})
        for key in ("stores", "store_ids", "permission_codes", "grants")
    ] + [
        ("TemplateInput", {k: v for k, v in director.items() if k != "scope_type"}),
        ("TemplateInput", {**director, "scope_type": "UNKNOWN"}),
        ("GrantInput", {k: v for k, v in grant.items() if k != "use_node_ids"}),
        ("GrantInput", {**grant, "scope_type": "TENANT"}),
        ("GrantInput", {**grant, "use_node_ids": [uid, uid]}),
        ("View", {"kind": "STORE"}),
        ("View", {"kind": "TENANT", "id": values["Profile"]["tenant_id"]}),
        ("Check", {**values["Check"], "operations": []}),
        ("Check", {**values["Check"], "store_ids": values["Check"]["store_ids"] * 2}),
        ("Decision", decision_bad),
        ("NewNode", {"name": "总部", "kind": "HQ"}),
        ("NewNode", {"name": "一店", "kind": "STORE"}),
        ("NewNode", {k: v for k, v in store.items() if k != "lifecycle_stage"}),
        ("NewNode", {**store, "lifecycle_stage": "DISABLED"}),
        ("NewNode", {**region, "lifecycle_stage": "PREPARING"}),
        ("NewNode", {**region, "actual_opening_date": None}),
        ("EditNode", {"planned_opening_date": "2027-02-29"}),
        ("EditNode", {"actual_opening_date": "2027-03-03T00:00:00Z"}),
        ("EditNode", {"lifecycle_stage": None}),
        ("EditNode", {"address": "   "}),
        ("EditNode", {"lifecycle_stage": "REGULAR", "status": "ACTIVE"}),
        ("Node", {k: v for k, v in node.items() if k != "actual_opening_date"}),
        ("Node", {k: v for k, v in node.items() if k != "lifecycle_stage"}),
        ("Node", {k: v for k, v in node.items() if k != "effective_status"}),
        ("Node", {**hq, "parent_id": uid}),
        ("Delegation", {**values["Delegation"], "editable_roles": []}),
        ("Delegation", {**values["Delegation"], "grantable_permissions": []}),
        ("ScopeDescriptor", {"allowed": True, "mode": "SUBTREE_ROOTS", "restriction": "NONE",
                             "org_authz_version": 1, "authz_version": 1, "max_age_seconds": 10}),
        ("ScopeDescriptor", {"allowed": True, "mode": "ALL_TENANT", "restriction": "NONE", "root_node_ids": [uid],
                             "org_authz_version": 1, "authz_version": 1, "max_age_seconds": 10}),
        ("ScopeDescriptor", {"allowed": False, "mode": "ALL_TENANT", "restriction": "DENY",
                             "org_authz_version": 1, "authz_version": 1, "max_age_seconds": 0}),
        ("WorkspaceState", {"entry": "DELEGATE", "tenant_id": uid, "tenant_name": "企业甲",
                            "context_version": "1", "available_actions": []}),
        ("WorkspaceState", {"entry": "TENANT_ADMIN", "tenant_id": uid, "tenant_name": "企业甲",
                            "role_id": uid, "role_name": "非法", "context_version": "1", "available_actions": []}),
        ("Profile", {**values["Profile"], "access": "BASIC"}),
        ("Error", {**values["Error"], "retry_after": 253402300799}),
    ]
    for name, invalid in bad + candidate_bad:
        check(not matches(name, invalid), "Unexpected acceptance: " + name)
    print(f"Examples OK: {len(examples) + len(valid)} valid, {len(bad) + len(candidate_bad)} invalid")


def validate_plan():
    requirements = (ROOT / "01-requirements.md").read_text()
    plan = (ROOT / "04-delivery.md").read_text()
    ids = re.findall(r"^\| (AC\d\d) ", requirements, re.M)
    check(Counter(ids) == Counter(f"AC{i:02}" for i in range(1, 15)), "Acceptance IDs")
    covered = set()
    for first, last in re.findall(r"AC(\d\d)(?:–AC(\d\d))?", plan.split("## 2.")[0]):
        covered.update(f"AC{i:02}" for i in range(int(first), int(last or first) + 1))
    check(covered == set(ids), "Card coverage")
    for doc in ROOT.glob("*.md"):
        cols = None
        for line in doc.read_text().splitlines():
            if line.startswith("|"):
                cols = cols or line.count("|")
                check(cols == line.count("|"), f"{doc.name}: {line}")
            else:
                cols = None
    print(f"Plan OK: {len(ids)} acceptance scenarios")


def validate_links_and_model():
    sql = (ROOT / "schema.sql").read_text()
    model = (ROOT / "02-database.md").read_text()
    tables = re.findall(r"^CREATE TABLE (\w+)", sql, re.M)
    check(len(tables) == 17 and all(name in model for name in tables), f"Table inventory: {len(tables)}")
    check("iam_delegated_permission" not in tables, "Removed table still in SQL")
    check("iam_join_code" not in tables and "iam_join_application" not in tables, "Deferred M3 tables in SQL")
    # Cross-repository links are checked when the consumer workspace is present.
    consumer = ROOT.parents[2] / "store-copilot"
    for doc in ROOT.glob("*.md"):
        for target in re.findall(r"\]\(([^)]+)\)", doc.read_text()):
            file, _, fragment = target.partition("#")
            path = (ROOT / file).resolve()
            if consumer in path.parents and not consumer.is_dir():
                continue
            check(path.is_file(), target)
            if fragment:
                headings = re.findall(r"^#+ (.*)$", path.read_text(), re.M)
                check(fragment in [s.replace(".", "").replace(" ", "-") for s in headings], target)
    print(f"Data model OK: {len(tables)} tables")


if __name__ == "__main__":
    validate_routes()
    validate_examples()
    validate_plan()
    validate_links_and_model()
