"""M0-02 设计回归。仅在核对源修订后显式运行 python3 -B docs/tests/test_platform_v2_producer.py --generate。"""
from hashlib import sha256
import json
import re
import sys
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import validate
import yaml

if __package__:
    from .test_platform_v2 import IAM, INTERNAL, design_root
else:
    from test_platform_v2 import IAM, INTERNAL, design_root


OUT = IAM / "server/src/test/resources/platform-v2/producer"
GROUPS = {
    "publisher": (("/internal/publisher/v2/",), "Publisher", 1),
    "admin": (("/api/v2/workspace", "/api/v2/tenants/"), "Workspace", 26),
    "internal": (("/internal/iam/v2/",), "Service", 12),
}
PURPOSES = ("NEW", "OPEN", "HISTORY")
CANDIDATES = {"candidates": "CandidateQuery", "eligibility": "CandidateBatch"}
SQL = ("schema.sql", "check-schema.sql")


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def subset(source, prefixes):
    paths = {p: item for p, item in source["paths"].items() if p.startswith(prefixes)}
    components = {}

    def include(kind, name):
        group = components.setdefault(kind, {})
        if name not in group:
            group[name] = source["components"][kind][name]
            visit(group[name])

    def visit(value):
        if isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, dict):
            if "$ref" in value:
                ref = value["$ref"]
                if not ref.startswith("#/components/"):
                    raise ValueError(ref)
                _, _, kind, name = ref.split("/")
                include(kind, name)
            for child in value.values():
                visit(child)

    visit(paths)
    # Security requirements name schemes directly, without a JSON Reference.
    for item in paths.values():
        for operation in item.values():
            for requirement in operation["security"]:
                for scheme in requirement:
                    include("securitySchemes", scheme)
    return {**source, "paths": paths, "components": components}


def examples(markdown):
    pairs = re.findall(r"<!-- schema: (\w+) -->\n~~~json\n(.*?)\n~~~", markdown, re.S)
    samples = {name: json.loads(body) for name, body in pairs if name != "Profile"}
    operator = samples["CandidateQuery"]["operator"]
    samples["searchNodes"] = {
        "subject": operator["subject"], "role_id": operator["context"]["role_id"],
        "authz_version": operator["authz_version"], "org_authz_version": operator["org_authz_version"],
        "purpose": "NEW",
    }
    # Store field changes against valid examples so each counterexample isolates one rule.
    invalid = {
        "purpose": [{"omit": "purpose"}, {"set": {"purpose": "UNKNOWN"}}, {"set": {"purpose": None}}],
        "candidates": [
            {"omit": "operator"}, {"set": {"job_purpose": "NOTIFY"}},
            {"set": {"exclude_self": False}}, {"set": {"allow_self_scope": True}},
            *({"omit": key} for key in ("candidate_scope", "required_operations", "store_ids")),
            *({"set": {"candidate_scope": v}} for v in (None, False, "", "UNKNOWN")),
        ],
        "eligibilityOnly": [{"omit": "membership_ids"}],
    }
    return {"examples": samples, "invalid": invalid, "expectedError": "INVALID_REQUEST"}


def error_statuses(markdown):
    result = {}
    for statuses, cell in re.findall(r"^\| (\d{3}(?: / \d{3})*) \| ([^|]+) \|", markdown, re.M):
        codes = re.findall(r"`([A-Z_]+)`", cell)
        numbers = [int(s) for s in statuses.split(" / ")]
        if len(numbers) == 1:
            numbers *= len(codes)
        result.update(zip(codes, numbers, strict=True))
    return result


def generate():
    root = design_root() / "docs/platform-v2"
    raw = {name: (root / name).read_bytes() for name in ("openapi.yaml", "03-contract.md", *SQL)}
    source = yaml.safe_load(raw["openapi.yaml"])
    markdown = raw["03-contract.md"].decode()
    files = {name: raw[name] for name in SQL}
    for group, (prefixes, _, _) in GROUPS.items():
        files[group + ".openapi.json"] = encode(subset(source, prefixes))
    files["cases.json"] = encode(examples(markdown))
    files["errors.json"] = encode(error_statuses(markdown))
    raw["iam-v1.sql"] = (IAM / "docs/iam-v1.sql").read_bytes()
    files["sha256.json"] = encode({
        "version": source["info"]["version"],
        "sources": {name: sha256(data).hexdigest() for name, data in raw.items()},
        "fixtures": {name: sha256(data).hexdigest() for name, data in files.items()},
    })
    return files


def validator(spec, schema):
    return Draft202012Validator({"components": spec["components"], **schema}, format_checker=FormatChecker())


def request_schema(spec, endpoint):
    body = spec["paths"][INTERNAL + "/" + endpoint]["post"]["requestBody"]
    if not body["required"]:
        raise ValueError(endpoint)
    return body["content"]["application/json"]["schema"]


class Producer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.specs = {g: json.loads((OUT / (g + ".openapi.json")).read_bytes()) for g in GROUPS}
        cls.internal = cls.specs["internal"]
        cls.cases = json.loads((OUT / "cases.json").read_bytes())
        cls.errors = json.loads((OUT / "errors.json").read_bytes())

    def test_current_revision(self):
        for name, expected in generate().items():
            with self.subTest(file=name):
                self.assertEqual(sha256((OUT / name).read_bytes()).digest(), sha256(expected).digest())

    def test_fingerprints_without_external_drafts(self):
        lock = json.loads((OUT / "sha256.json").read_bytes())
        self.assertEqual(lock["version"], "3.0.0-draft.4")
        self.assertEqual(lock["sources"]["iam-v1.sql"], sha256((IAM / "docs/iam-v1.sql").read_bytes()).hexdigest())
        self.assertEqual(set(lock["fixtures"]), {*SQL, "cases.json", "errors.json",
                                                *(g + ".openapi.json" for g in GROUPS)})
        for name, digest in lock["fixtures"].items():
            self.assertEqual(sha256((OUT / name).read_bytes()).hexdigest(), digest, name)
        for name in SQL:
            self.assertEqual(lock["fixtures"][name], lock["sources"][name])

    def test_standalone_subsets(self):
        seen = set()
        for group, (prefixes, scheme, count) in GROUPS.items():
            spec = self.specs[group]
            validate(spec)
            self.assertEqual(spec["info"]["version"], "3.0.0-draft.4")
            self.assertEqual(spec, subset(spec, prefixes))
            components = spec["components"]
            self.assertEqual(set(components["securitySchemes"]), {scheme})
            auth = components["securitySchemes"][scheme]
            if scheme == "Workspace":
                self.assertEqual((auth["type"], auth["in"], auth["name"]),
                                 ("apiKey", "cookie", "__Host-iam-workspace"))
            else:
                self.assertEqual(auth["type"], "mutualTLS")
            operations = [op for item in spec["paths"].values() for op in item.values()]
            self.assertEqual(len(operations), count)
            for op in operations:
                self.assertNotIn(op["operationId"], seen)
                seen.add(op["operationId"])
                self.assertEqual(op["security"], [{scheme: []}])
                self.assertEqual(op["responses"]["default"], {"$ref": "#/components/responses/Failure"})
            failure = components["responses"]["Failure"]
            self.assertIn("Retry-After", failure["headers"])
            self.assertEqual(failure["content"]["application/json"]["schema"], {"$ref": "#/components/schemas/Error"})
            self.assertCountEqual(components["schemas"]["Error"]["properties"]["code"]["enum"], self.errors.keys())

    def test_headers_and_errors(self):
        params = self.specs["admin"]["components"]["parameters"]
        self.assertEqual({(p["in"], p["name"], p["required"]) for p in params.values()}, {
            ("header", "Idempotency-Key", True), ("header", "X-Expected-Revision", True),
            ("header", "X-Context-Version", True), ("header", "X-CSRF-Token", True),
            ("header", "X-Policy-Revision", False),
        })
        self.assertEqual(self.specs["publisher"]["components"]["parameters"], {"Key": params["Key"]})
        for path, item in self.specs["admin"]["paths"].items():
            header = "X-CSRF-Token" if path.startswith("/api/v2/workspace") else "X-Policy-Revision"
            for op in item.values():
                self.assertTrue(op["responses"]["200"]["headers"][header]["required"], op["operationId"])
        self.assertEqual(self.errors, {
            "INVALID_REQUEST": 400, "REAUTH_REQUIRED": 401, "SESSION_REVOKED": 401,
            "ACCESS_DENIED": 403, "PRODUCT_NOT_SUBSCRIBED": 403, "SCOPE_DENIED": 403,
            "NOT_FOUND": 404, "VERSION_CONFLICT": 409, "ROLE_CONTEXT_CHANGED": 409,
            "CURSOR_STALE": 409, "REQUEST_CONFLICT": 409, "RATE_LIMITED": 429,
            "AUTH_STATE_UNAVAILABLE": 503, "INTERNAL_ERROR": 500,
        })
        self.assertEqual(self.errors[self.cases["expectedError"]], 400)

    def test_contract_examples(self):
        examples = self.cases["examples"]
        self.assertEqual(set(examples), {"TemplateInput", "GrantInput", "NewNode", "EditNode", "Node",
                                         "Delegation", "Check", "Decision", "ScopeDescriptor", "CandidateQuery",
                                         "CandidateBatch", "Error", "searchNodes"})
        for name, example in examples.items():
            if name != "searchNodes":
                owners = [s for s in self.specs.values() if name in s["components"]["schemas"]]
                self.assertTrue(owners, name)
                for spec in owners:
                    validator(spec, spec["components"]["schemas"][name]).validate(example)

    def check_purpose(self, spec, schema, example):
        self.assertIn("purpose", schema["required"])
        purpose = schema["properties"]["purpose"]
        self.assertEqual(purpose["type"], "string")
        self.assertNotIn("default", purpose)
        self.assertCountEqual(purpose["enum"], PURPOSES)
        check = validator(spec, schema)
        for value in PURPOSES:
            check.validate({**example, "purpose": value})
        self.check_invalid(check, example, "purpose")

    def check_invalid(self, check, example, group):
        for change in self.cases["invalid"][group]:
            with self.subTest(group=group, change=change):
                body = {**example, **change.get("set", {})}
                if "omit" in change:
                    del body[change["omit"]]
                self.assertFalse(check.is_valid(body))

    def test_search_nodes(self):
        self.assertEqual(self.internal["paths"][INTERNAL + "/nodes"]["post"]["operationId"], "searchNodes")
        schema = request_schema(self.internal, "nodes")
        self.check_purpose(self.internal, schema, self.cases["examples"]["searchNodes"])

    def test_get_nodes_source_only(self):
        # Q25 binds the gateway too, but this route must not be shipped in IAM subsets.
        source = yaml.safe_load((design_root() / "docs/platform-v2/openapi.yaml").read_bytes())
        route = source["paths"]["/api/v2/me/nodes"]["get"]
        self.assertEqual(route["operationId"], "getNodes")
        query = [p for p in route["parameters"] if p.get("in") == "query"]
        schema = {"type": "object", "properties": {p["name"]: p["schema"] for p in query},
                  "required": [p["name"] for p in query if p["required"]]}
        node = self.cases["examples"]["searchNodes"]
        self.check_purpose(source, schema, {"role_id": node["role_id"], "purpose": node["purpose"]})

    def test_candidates_and_eligibility(self):
        for endpoint, name in CANDIDATES.items():
            with self.subTest(endpoint=endpoint):
                ref = request_schema(self.internal, endpoint)
                self.assertEqual(ref, {"$ref": "#/components/schemas/" + name})
                schema = self.internal["components"]["schemas"][name]
                scope = schema["properties"]["candidate_scope"]
                self.assertIn("candidate_scope", schema["required"])
                self.assertNotIn("default", scope)
                self.assertCountEqual(scope["enum"], ["ALLOW_SELF", "EXCLUDE_SELF"])
                example = self.cases["examples"][name]
                self.check_purpose(self.internal, schema, example)
                check = validator(self.internal, ref)
                job = {k: v for k, v in example.items() if k != "operator"}
                for value in ("ALLOW_SELF", "EXCLUDE_SELF"):
                    check.validate({**example, "candidate_scope": value})
                    check.validate({**job, "candidate_scope": value, "job_purpose": "NOTIFY"})
                self.check_invalid(check, example, "candidates")
                if endpoint == "eligibility":
                    self.check_invalid(check, example, "eligibilityOnly")


if __name__ == "__main__":
    if sys.argv[1:] == ["--generate"]:
        generated = generate()
        OUT.mkdir(parents=True, exist_ok=True)
        for filename, data in generated.items():
            (OUT / filename).write_bytes(data)
    else:
        unittest.main()
