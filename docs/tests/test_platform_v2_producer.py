"""IAM V2 设计夹具。仅显式运行 python3 -B docs/tests/test_platform_v2_producer.py --generate 更新。"""
from hashlib import sha256
import json
import re
import sys
import unittest

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from openapi_spec_validator import validate

if __package__:
    from .test_platform_v2 import IAM, INTERNAL, V2, referenced_components
else:
    from test_platform_v2 import IAM, INTERNAL, V2, referenced_components


OUT = IAM / "server/src/test/resources/platform-v2/producer"
SOURCE = V2 / "openapi.yaml"
CONTRACT = V2 / "03-contract.md"
PREFIXES = {
    "publisher": ("/internal/publisher/v2/products/",),
    "management": ("/api/v2/workspace", "/api/v2/tenants/"),
    "internal": (INTERNAL + "/",),
}
CANDIDATES = {"candidates": "CandidateQuery", "eligibility": "CandidateBatch"}
PURPOSES = ["NEW", "OPEN", "HISTORY"]


def subset(source, prefixes):
    paths = {path: item for path, item in source["paths"].items() if path.startswith(prefixes)}
    return {
        "openapi": source["openapi"],
        "info": source["info"],
        "paths": paths,
        "components": referenced_components(source, paths),
    }


def candidate_cases(example):
    job = {k: v for k, v in example.items() if k != "operator"}
    return {
        "valid": {
            "operator": example,
            "job": {**job, "job_purpose": "NOTIFY"},
            "management": {**example, "candidate_scope": "EXCLUDE_SELF"},
        },
        "invalid": {
            "both": {**example, "job_purpose": "NOTIFY"},
            "neither": job,
            "missing_scope": {k: v for k, v in example.items() if k != "candidate_scope"},
            "missing_purpose": {k: v for k, v in example.items() if k != "purpose"},
            "unknown_scope": {**example, "candidate_scope": "UNKNOWN"},
            "legacy_allow": {**example, "allow_self_scope": True},
            "legacy_exclude": {**example, "exclude_self": False},
        },
    }


def node_cases(base):
    return {
        "valid": [{**base, "purpose": purpose} for purpose in PURPOSES],
        "invalid": [base, {**base, "purpose": "UNKNOWN"}, {**base, "purpose": ""}],
    }


def fixtures(contract):
    examples = {name: json.loads(raw) for name, raw in re.findall(
        r"<!-- schema: (\w+) -->\n~~~json\n(.*?)\n~~~", contract, re.S)}
    # getNodes 只核对 Q25 查询参数，不将巡店路由带入生产方 OpenAPI。
    operator = examples["CandidateQuery"]["operator"]
    role = {"role_id": operator["context"]["role_id"]}
    search = {key: operator[key] for key in ("subject", "org_authz_version", "authz_version")}
    return {
        # 最小测试产品，不将巡店执行总监片段误作完整发布清单。
        "publishCatalog": {
            "version": 1,
            "permissions": [{
                "permission_code": "example.read", "name": "示例读取", "module": "示例",
                "clients": ["WEB"], "scope_kind": "STORE",
                "qualification": False, "configurable": True,
            }],
            "templates": [{
                "template_code": "EXAMPLE", "name": "示例", "scope_type": "OWN_STORES",
                "permission_codes": ["example.read"],
            }],
        },
        "examples": {k: v for k, v in examples.items()
                     if k not in ("Profile", *CANDIDATES.values())},
        "searchNodes": node_cases({**role, **search}),
        "getNodes": node_cases(role),
        **{name: candidate_cases(examples[name]) for name in CANDIDATES.values()},
    }


def error_statuses(contract):
    # §4 的 429 / 503 一行按顺序配对，其余各行共用一个状态码。
    result = {}
    for status, codes in re.findall(r"^\| (\d{3}(?: / \d{3})*) \| ([^|]+) \|", contract, re.M):
        statuses = [int(value) for value in status.split(" / ")]
        names = re.findall(r"`([A-Z_]+)`", codes)
        if len(statuses) == 1:
            statuses *= len(names)
        result.update(zip(names, statuses, strict=True))
    return result


def artifacts(source):
    contract = CONTRACT.read_text(encoding="utf-8")
    docs = {name: subset(source, prefixes) for name, prefixes in PREFIXES.items()}
    docs.update(fixtures=fixtures(contract), errors=error_statuses(contract))
    return {OUT / (name + ".json"): (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
            for name, value in docs.items()}


def fingerprints(files):
    inputs = {SOURCE: SOURCE.read_bytes(), CONTRACT: CONTRACT.read_bytes(), **files}
    return "".join(f"{sha256(data).hexdigest()}  {path.relative_to(IAM).as_posix()}\n"
                   for path, data in inputs.items()).encode()


def generate():
    files = artifacts(yaml.safe_load(SOURCE.read_bytes()))
    OUT.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        path.write_bytes(data)
    (OUT / "SHA256SUMS").write_bytes(fingerprints(files))


def validator(spec, schema):
    return Draft202012Validator({"components": spec["components"], **schema},
                                format_checker=FormatChecker())


class ProducerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = yaml.safe_load(SOURCE.read_bytes())
        cls.specs = {name: json.loads((OUT / f"{name}.json").read_bytes()) for name in PREFIXES}
        cls.cases = json.loads((OUT / "fixtures.json").read_bytes())
        cls.errors = json.loads((OUT / "errors.json").read_bytes())

    def test_exact_artifacts_and_source_fingerprints(self):
        files = artifacts(self.source)
        for path, data in files.items():
            with self.subTest(file=path.name):
                self.assertEqual(path.read_bytes(), data)
        self.assertEqual((OUT / "SHA256SUMS").read_bytes(), fingerprints(files))

    def test_operation_partition_and_security(self):
        expected = {"publisher": (1, "Publisher"), "management": (26, "Workspace"),
                    "internal": (12, "Service")}
        covered = []
        for name, spec in self.specs.items():
            validate(spec)
            count, scheme = expected[name]
            self.assertEqual(spec["info"]["version"], "3.0.0-draft.4")
            self.assertEqual(set(spec["components"]["securitySchemes"]), {scheme})
            operations = [op for methods in spec["paths"].values() for op in methods.values()]
            self.assertEqual(len(operations), count)
            for op in operations:
                covered.append(op["operationId"])
                self.assertEqual(op["security"], [{scheme: []}])
                self.assertEqual(op["responses"]["default"], {"$ref": "#/components/responses/Failure"})
        self.assertCountEqual(covered, [op["operationId"] for methods in self.source["paths"].values()
                                       for op in methods.values() if op["tags"] != ["巡店"]])
        self.assertEqual(len(set(covered)), 39)

    def test_headers_and_errors(self):
        management = self.specs["management"]
        headers = management["components"]["parameters"]
        self.assertEqual({p["name"]: p["required"] for p in headers.values() if p["in"] == "header"},
                         {"X-Context-Version": True, "X-CSRF-Token": True, "Idempotency-Key": True,
                          "X-Expected-Revision": True, "X-Policy-Revision": False})
        self.assertEqual(self.specs["publisher"]["components"]["parameters"], {"Key": headers["Key"]})
        self.assertEqual(self.errors, {
            "INVALID_REQUEST": 400, "REAUTH_REQUIRED": 401, "SESSION_REVOKED": 401,
            "ACCESS_DENIED": 403, "PRODUCT_NOT_SUBSCRIBED": 403, "SCOPE_DENIED": 403,
            "NOT_FOUND": 404, "VERSION_CONFLICT": 409, "ROLE_CONTEXT_CHANGED": 409,
            "CURSOR_STALE": 409, "REQUEST_CONFLICT": 409, "RATE_LIMITED": 429,
            "AUTH_STATE_UNAVAILABLE": 503, "INTERNAL_ERROR": 500,
        })
        for spec in self.specs.values():
            components = spec["components"]
            error = components["schemas"]["Error"]["properties"]
            self.assertCountEqual(error["code"]["enum"], self.errors)
            failure = components["responses"]["Failure"]
            self.assertEqual(failure["content"]["application/json"]["schema"]["$ref"],
                             "#/components/schemas/Error")
            retry = failure["headers"]["Retry-After"]
            self.assertFalse(retry["required"])
            self.assertEqual(retry["schema"], {"type": "integer", "minimum": 0, "maximum": 86400})
            self.assertEqual(error["retry_after"]["maximum"], 86400)

    def test_documented_examples_use_extracted_schemas(self):
        for name, example in self.cases["examples"].items():
            owners = [s for s in self.specs.values() if name in s["components"]["schemas"]]
            self.assertTrue(owners, name)
            for spec in owners:
                validator(spec, {"$ref": "#/components/schemas/" + name}).validate(example)

    def test_publisher_release(self):
        spec = self.specs["publisher"]
        put = spec["paths"]["/internal/publisher/v2/products/{product_id}/catalog"]["put"]
        self.assertEqual(put["operationId"], "publishCatalog")
        self.assertIn({"$ref": "#/components/parameters/Key"}, put["parameters"])
        schema = put["requestBody"]["content"]["application/json"]["schema"]
        check = validator(spec, schema)
        release = self.cases["publishCatalog"]
        check.validate(release)
        self.assertFalse(check.is_valid({**release, "permissions": []}))
        self.assertFalse(check.is_valid({**release, "version": 0}))
        template, = release["templates"]
        self.assertFalse(check.is_valid({**release, "templates": [
            {k: v for k, v in template.items() if k != "scope_type"}
        ]}))

    def test_candidate_requests(self):
        spec = self.specs["internal"]
        for endpoint, name in CANDIDATES.items():
            body = spec["paths"][INTERNAL + "/" + endpoint]["post"]["requestBody"]
            self.assertTrue(body["required"])
            schema = body["content"]["application/json"]["schema"]
            self.assertEqual(schema, {"$ref": "#/components/schemas/" + name})
            check = validator(spec, schema)
            cases = self.cases[name]
            for label, value in cases["valid"].items():
                with self.subTest(model=name, valid=label):
                    check.validate(value)
            for label, value in cases["invalid"].items():
                with self.subTest(model=name, invalid=label):
                    self.assertFalse(check.is_valid(value))
        batch = self.cases["CandidateBatch"]["valid"]["operator"]
        ids = [f"77777777-7777-4777-8777-{i:012d}" for i in range(201)]
        check = validator(spec, {"$ref": "#/components/schemas/CandidateBatch"})
        check.validate({**batch, "membership_ids": ids[:200]})
        for invalid in ([], ids, ids[:1] * 2):
            self.assertFalse(check.is_valid({**batch, "membership_ids": invalid}))
        self.assertFalse(check.is_valid(self.cases["CandidateQuery"]["valid"]["operator"]))

    def test_q25_node_purpose(self):
        internal = self.specs["internal"]
        body = internal["paths"][INTERNAL + "/nodes"]["post"]["requestBody"]
        self.assertTrue(body["required"])
        search = body["content"]["application/json"]["schema"]
        params = self.source["paths"]["/api/v2/me/nodes"]["get"]["parameters"]
        query = [p for p in params if p.get("in") == "query"]
        get = {"type": "object", "properties": {p["name"]: p["schema"] for p in query},
               "required": [p["name"] for p in query if p["required"]]}
        for name, schema in (("searchNodes", search), ("getNodes", get)):
            self.assertIn("purpose", schema["required"])
            purpose = schema["properties"]["purpose"]
            self.assertEqual(purpose["type"], "string")
            self.assertNotIn("default", purpose)
            self.assertCountEqual(purpose["enum"], PURPOSES)
            check = validator(internal, schema)
            for value in self.cases[name]["valid"]:
                check.validate(value)
            for value in self.cases[name]["invalid"]:
                with self.subTest(operation=name, invalid=value.get("purpose")):
                    self.assertFalse(check.is_valid(value))


if __name__ == "__main__":
    if sys.argv[1:] == ["--generate"]:
        generate()
    else:
        unittest.main()
