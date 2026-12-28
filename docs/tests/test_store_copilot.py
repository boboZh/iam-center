"""IAM 提供方 V1 样例与部署摘录检查。无需相邻的消费端仓库。"""
from copy import deepcopy
import importlib.util
import json
import re
from pathlib import Path
import unittest
import sys

from jsonschema import Draft202012Validator, FormatChecker
import yaml


HERE = Path(__file__).resolve().parent
DEPLOY = HERE.parents[1] / "deploy/clients/store-copilot"
module = importlib.util.spec_from_file_location("registration", DEPLOY / "check.py")
registration = importlib.util.module_from_spec(module)
module.loader.exec_module(registration)
SPEC = registration.SPEC
IDENTITY = json.loads((DEPLOY / "identity.example.json").read_text())
SAMPLE = json.loads((HERE / "fixtures/store-copilot-v1.json").read_text())


def validator(schema):
    return Draft202012Validator({**schema, "components": SPEC["components"]}, format_checker=FormatChecker())


class Registration(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((DEPLOY / "registration.example.json").read_text())

    def test_deployment_template_matches_registered_clients(self):
        registration.check(self.data)
        self.assertEqual(self.data["mini"]["client_id"], SAMPLE["login"]["client_id"])
        for kind in ("internal", "public"):
            config = yaml.safe_load((DEPLOY / (kind + ".yml.example")).read_text())
            if kind == "public":
                entry = config["iam"]["invitation"]["entries"]["FORM"]
                self.assertEqual(set(entry), {"url", "client-id"})
            else:
                self.assertTrue(config["server"]["ssl"]["enabled"])
                self.assertEqual(config["server"]["ssl"]["client-auth"], "want")
                internal = config["iam"]["internal"]
                self.assertEqual([s["service-id"] for s in internal["services"]], ["store-api", "store-worker"])
                for service, prefix in zip(internal["services"], ("STORE_API", "STORE_WORKER")):
                    self.assertEqual(internal["verify"]["per-minute"][service["service-id"]],
                                     "${" + prefix + "_VERIFY_PER_MINUTE}")
                    self.assertEqual(service["certificate-sha256"], "${" + prefix + "_CERT_SHA256}")
                    self.assertEqual(service["sources"], ["${" + prefix + "_SOURCE_CIDR}"])
                self.assertEqual(set(internal["wechat"]), {"store-worker"})
                for op in ("token", "recipient"):
                    policy = internal["wechat"]["store-worker"][op]
                    self.assertEqual(policy["clients"], ["${IAM_MINI_CLIENT_ID}"])
                    self.assertEqual(policy["per-minute"], "${STORE_WECHAT_" + op.upper() + "_PER_MINUTE}")

    def test_worker_and_api_are_distinct_and_grants_match_the_registered_app(self):
        internal = self.data["iam"]["internal"]
        worker = internal["wechat"]["store-worker"]
        services = internal["services"]
        for obj, key, value in (
            (services[1], "certificate-sha256", services[0]["certificate-sha256"]),
            (services[1], "service-id", "store-api"),
            (internal["wechat"], "store-api", worker),
            (worker["token"], "clients", [self.data["web"]["client_id"]]),
            (worker["recipient"], "per-minute", None),
            (worker["token"], "timeout", "0ms"),
            (worker["recipient"], "concurrency", False),
        ):
            original = obj.get(key)
            obj[key] = value
            with self.assertRaises(registration.Mismatch):
                registration.check(self.data)
            if original is None:
                del obj[key]
            else:
                obj[key] = original
        services.append(dict(services[1], **{"certificate-sha256": "c" * 64}))
        registration.check(self.data)

    def test_invitation_defaults_to_frontend_root(self):
        config = self.data["config"]
        entry = self.data["iam"]["invitation"]["entries"]["FORM"]
        self.assertEqual(entry["url"], config["BFF_ORIGIN"] + "/")
        self.assertEqual(config.pop("BASE_URL"), "/")
        registration.check(self.data)
        entry["url"] = config["BFF_ORIGIN"] + "/start"
        with self.assertRaisesRegex(registration.Mismatch, "BASE_URL"):
            registration.check(self.data)

    def test_invitation_matches_frontend_subpath_exactly(self):
        config = self.data["config"]
        entry = self.data["iam"]["invitation"]["entries"]["FORM"]
        config["BASE_URL"] = "/forms/"
        entry["url"] = config["BFF_ORIGIN"] + "/forms/"
        registration.check(self.data)
        for path in ("/", "/forms", "/other/"):
            with self.subTest(path=path):
                entry["url"] = config["BFF_ORIGIN"] + path
                with self.assertRaisesRegex(registration.Mismatch, "BASE_URL"):
                    registration.check(self.data)
        config["BASE_URL"] = "/forms"
        entry["url"] = config["BFF_ORIGIN"] + "/forms"
        with self.assertRaisesRegex(registration.Mismatch, "BASE_URL"):
            registration.check(self.data)

    def test_matching_frontend_path_still_requires_same_origin(self):
        entry = self.data["iam"]["invitation"]["entries"]["FORM"]
        entry["url"] = "https://other.example.test/"
        with self.assertRaisesRegex(registration.Mismatch, "^invitation URL$"):
            registration.check(self.data)

    def test_matching_frontend_path_cannot_be_another_registered_callback(self):
        entry = self.data["iam"]["invitation"]["entries"]["FORM"]
        self.data["web"]["redirect_uris"].append(entry["url"])
        with self.assertRaisesRegex(registration.Mismatch, "^invitation URL$"):
            registration.check(self.data)

    def test_requires_an_independent_verification_quota(self):
        for value in (None, 0, -1, "37", True, 2**31):
            self.data["iam"]["internal"]["verify"]["per-minute"]["store-worker"] = value
            with self.assertRaises(registration.Mismatch):
                registration.check(self.data)

    def test_rejects_deployment_drift(self):
        data = self.data
        entry = data["iam"]["invitation"]["entries"]["FORM"]
        service = data["iam"]["internal"]["services"][0]
        callback = data["web"]["redirect_uris"][0]
        for section, key, wrong in (
            (data["discovery"], "jwks_uri", "https://auth.example.test/oauth2/jwks"),
            (data["config"], "IAM_MEMBERS_URL", data["config"]["IAM_ISSUER"]),
            (data["product"], "status", "DISABLED"),
            (data["mini"], "product_id", SAMPLE["member"]["account_id"]),
            (data["mini"], "client_type", "WX_MINI"),
            (data["web"], "redirect_uris", [callback + "/"]),
            (entry, "client-id", data["mini"]["client_id"]),
            (entry, "url", callback), (entry, "url", callback + "?x=1"),
            (entry, "url", "https://other.example.test/start"),
            (service, "product-code", "OTHER"), (service, "sources", []),
            (data["config"], "redis_reader", "iam"),
        ):
            with self.subTest(key=key):
                original = section[key]
                section[key] = wrong
                with self.assertRaises(registration.Mismatch):
                    registration.check(data)
                section[key] = original


class Provider(unittest.TestCase):
    def test_guard_keeps_membership_in_profile_and_user_context(self):
        guide = (HERE.parent / "iam-cross-language-integration-guide.md").read_text()
        # 同一账号重入同一企业时，只有关系 ID 能区分两次任职。
        for call in ("find_or_create_without_permissions", "UserContext"):
            with self.subTest(call=call):
                arguments = re.search(rf"\b{call}\((.*)\)", guide)
                self.assertIsNotNone(arguments)
                fields = set(re.findall(r"\bc\.(\w+)", arguments.group(1)))
                self.assertLessEqual({"tenant_id", "membership_id", "sub"}, fields)

    def test_mini_and_switch(self):
        for path, name, old in (
            ("wechat/login", "login", {"code": "wx"}),
            ("wechat/bind", "bind", {"code": "wx", "phone_code": "phone"}),
            ("refresh", "refresh", {"refresh_token": "rt"}),
            ("switch-tenant", "switch", {"subject_token": "at", "tenant_id": SAMPLE["tokens"]["tenant_id"]}),
        ):
            with self.subTest(path=path):
                op = SPEC["paths"]["/api/auth/" + path]["post"]
                body = op["requestBody"]["content"]
                self.assertEqual(set(body), {"application/json"})
                request = validator(body["application/json"]["schema"])
                request.validate(SAMPLE[name])
                self.assertFalse(request.is_valid(old))
                response = validator(op["responses"]["200"]["content"]["application/json"]["schema"])
                response.validate(SAMPLE["tokens"])
                self.assertFalse(response.is_valid({**SAMPLE["tokens"], "openid": "unexpected"}))
                self.assertEqual(op["security"], [{"AT": []}] if name == "switch" else [])
        login = SPEC["paths"]["/api/auth/wechat/login"]["post"]
        self.assertEqual(login["responses"]["409"], {"$ref": "#/components/responses/Error409"})
        validator(SPEC["components"]["schemas"]["Error409"]).validate(SAMPLE["unbound"])
        self.assertEqual(SAMPLE["unbound"]["binding_ticket"], SAMPLE["bind"]["binding_ticket"])

    def test_fixed_identity_examples_match_guide_and_openapi(self):
        state = IDENTITY["authStateResponse"]
        request = IDENTITY["authStateRequest"]
        business = IDENTITY["business"]
        schemas = SPEC["components"]["schemas"]
        validator(schemas["BusinessSessionTokens"]).validate(business)
        op = SPEC["paths"]["/internal/iam/auth-state"]["post"]
        self.assertEqual(request, op["requestBody"]["content"]["application/json"]["example"])
        self.assertEqual(state, op["responses"]["200"]["content"]["application/json"]["example"])
        self.assertEqual(request["membershipId"], business["membership_id"])
        self.assertEqual(request["tenantId"], business["tenant_id"])
        self.assertEqual(state["membership"]["version"], business["membership_version"])
        guide = (HERE.parent / "iam-cross-language-integration-guide.md").read_text().split("## 4. Redis")[1]
        blocks = [json.loads(body) for body in re.findall(r"```(?:json|jsonschema)\n(.*?)\n```", guide, re.S)[:3]]
        schema, sample_request, sample_state = blocks
        self.assertEqual(sample_request, request)
        self.assertEqual(sample_state, state)
        for check in (validator(schemas["AuthState"]), Draft202012Validator(schema, format_checker=FormatChecker())):
            check.validate(state)
            check.validate(dict(state, membership=IDENTITY["blockedMembership"]))
            check.validate(dict(state, session=IDENTITY["revokedSession"]))
            self.assertFalse(check.is_valid(dict(state, membership=dict(IDENTITY["blockedMembership"],
                                                                        membershipId=request["membershipId"]))))
            for key in ("membership", "session"):
                self.assertEqual(state[key]["membershipId"], request["membershipId"])
                for invalid in ("not-a-uuid", None):
                    self.assertFalse(check.is_valid({**state, key: dict(state[key], membershipId=invalid)}))
        self.assertEqual(IDENTITY["revokedSession"]["membershipId"], request["membershipId"])

    def test_handoff_examples_follow_exact_relationship(self):
        root = "/internal/iam/tenants/{tenant_id}"
        for suffix, method, names in (
            ("/members", "get", ["directory"]),
            ("/memberships/verify", "post", ["verifyResponse", "afterRevocation"]),
            ("/memberships/{membership_id}/invitation-grant", "get", ["invitationGrant", "noInvitation"]),
        ):
            operation = SPEC["paths"][root + suffix][method]
            response = validator(operation["responses"]["200"]["content"]["application/json"]["schema"])
            for name in names:
                response.validate(IDENTITY[name])
            if method == "post":
                validator(operation["requestBody"]["content"]["application/json"]["schema"]).validate(
                    IDENTITY["verifyRequest"])
        if SPEC is registration.SPEC:
            for schema, key in (("SubscribedProducts", "subscribedProducts"),
                                ("ReplaceProductAdmins", "replaceAdmins"), ("ProductAdminRoster", "roster")):
                validator(SPEC["components"]["schemas"][schema]).validate(IDENTITY[key])
        mid = IDENTITY["business"]["membership_id"]
        for name, version, active in (("verifyResponse", 2, True), ("afterRevocation", 3, False)):
            items = IDENTITY[name]["items"]
            self.assertCountEqual([item["membership_id"] for item in items], IDENTITY["verifyRequest"]["membership_ids"])
            known = next(item for item in items if item["membership_id"] == mid)
            self.assertEqual(known["membership_version"], IDENTITY["business"]["membership_version"])
            self.assertEqual(known["account_id"], IDENTITY["invitationGrant"]["account_id"])
            self.assertEqual((known["admin_version"], known["product_admin"]), (version, active))

    def test_membership_verification_and_invitation(self):
        root = "/internal/iam/tenants/{tenant_id}/memberships"
        operation = SPEC["paths"][root + "/verify"]["post"]
        request = validator(operation["requestBody"]["content"]["application/json"]["schema"])
        response = validator(operation["responses"]["200"]["content"]["application/json"]["schema"])
        ids = [f"aaaa0000-0000-4000-8000-{i:012d}" for i in range(201)]
        for values in (ids[:1], ids[:200]):
            request.validate(dict(membership_ids=values))
        for bad in ([], ids, ids[:1] * 2, [ids[0].upper()], [None], [1]):
            self.assertFalse(request.is_valid(dict(membership_ids=bad)))
        known = dict(membership_id=ids[0], account_id=SAMPLE["member"]["account_id"], account_status="ACTIVE",
                     membership_status="ACTIVE", display_name="林禾", membership_version=1,
                     product_admin=True, admin_version=2)
        unknown = dict(membership_id=ids[1], membership_status="UNKNOWN")
        response.validate(dict(items=[unknown, known]))
        response.validate(dict(items=[dict(known, membership_status="REMOVED", product_admin=False)]))
        for bad in (dict(unknown, account_id=ids[0]), dict(known, product_admin=1), dict(known, admin_version=0),
                    dict(known, membership_status="DISABLED"), dict(known, role="admin")):
            self.assertFalse(response.is_valid(dict(items=[bad])))
        for field in known:
            self.assertFalse(response.is_valid(dict(items=[{k: v for k, v in known.items() if k != field}])))
        op = SPEC["paths"][root + "/{membership_id}/invitation-grant"]["get"]
        self.assertIn("404", op["responses"])
        grant = validator(op["responses"]["200"]["content"]["application/json"]["schema"])
        row = dict(membership_id=ids[0], account_id=known["account_id"], invitation_id=None)
        grant.validate(row)
        grant.validate(dict(row, **SAMPLE["grant"]))
        self.assertFalse(grant.is_valid(SAMPLE["grant"]))

    def test_consumed_operations_and_referenced_components(self):
        root = "/internal/iam/tenants/{tenant_id}"
        expected = {"/.well-known/openid-configuration", "/.well-known/jwks.json", "/oauth2/authorize",
                    "/oauth2/token", "/api/auth/wechat/login", "/api/auth/wechat/bind", "/api/auth/refresh",
                    "/api/auth/switch-tenant", "/api/auth/logout", "/api/iam/me", "/internal/iam/auth-state",
                    root + "/members", root + "/members/batch", root + "/memberships/verify",
                    root + "/memberships/{membership_id}/invitation-grant", "/internal/iam/wechat/access-token",
                    root + "/wechat/recipients/resolve"}
        self.assertEqual(registration.SPEC["info"]["version"], "2.1.0")
        if SPEC is not registration.SPEC:
            self.assertEqual(set(SPEC["paths"]), expected)
        self.assert_consumed_components(SPEC, expected)

    def test_rejects_old_consumer_version(self):
        consumer = deepcopy(registration.SPEC)
        consumer["info"]["version"] = "1.0.0"
        with self.assertRaisesRegex(AssertionError, "info.*version"):
            self.assert_consumed_components(consumer, {"/oauth2/token"})

    def test_rejects_client_scheme_drift(self):
        consumer = deepcopy(registration.SPEC)
        consumer["components"]["securitySchemes"]["Client"]["scheme"] = "bearer"
        with self.assertRaisesRegex(AssertionError, "securitySchemes.*Client"):
            self.assert_consumed_components(consumer, {"/oauth2/token"})

    def assert_consumed_components(self, spec, expected):
        checked = set()

        def compare(pointer):
            if pointer in checked:
                return
            checked.add(pointer)
            provider, consumer = registration.SPEC, spec
            for key in pointer:
                provider, consumer = provider[key], consumer[key]
            self.assertEqual(consumer, provider, pointer)
            for ref in re.findall(r'"\$ref": "#/([^"]+)"', json.dumps(provider)):
                compare(tuple(ref.split("/")))

        compare(("info", "version"))
        schemes = {"Service", "AT"}
        for path in expected:
            compare(("paths", path))
            # security 通过名称引用认证方案，无法沿 $ref 找到。
            for operation in spec["paths"][path].values():
                if isinstance(operation, dict):
                    for requirement in operation.get("security", []):
                        schemes.update(requirement)
        for scheme in sorted(schemes):
            compare(("components", "securitySchemes", scheme))

    def test_internal_service_contract(self):
        paths = SPEC["paths"]
        directory = "/internal/iam/tenants/{tenant_id}/members"
        self.assertEqual(SPEC["components"]["securitySchemes"]["Service"]["type"], "mutualTLS")
        relations = "/internal/iam/tenants/{tenant_id}/memberships"
        for path in (directory, directory + "/batch", relations + "/verify",
                     relations + "/{membership_id}/invitation-grant", "/internal/iam/auth-state",
                     "/internal/iam/wechat/access-token", "/internal/iam/tenants/{tenant_id}/wechat/recipients/resolve"):
            for operation in paths[path].values():
                self.assertEqual(operation["security"], [{"Service": []}])
        # 旧账号接口只在 IAM 提供方保留，不要求 Store 继续消费。
        if SPEC is registration.SPEC:
            grant = paths[directory + "/{account_id}/invitation-grant"]["get"]["responses"]["200"]
            validator(grant["content"]["application/json"]["schema"]).validate(SAMPLE["grant"])
            self.assertEqual(paths[directory + "/active-batch"]["post"]["security"], [{"Service": []}])
        validator(SPEC["components"]["schemas"]["ActiveMember"]).validate(SAMPLE["member"])
        op = paths["/internal/iam/auth-state"]["post"]
        provider = registration.SPEC["paths"]["/internal/iam/auth-state"]["post"]
        request = op["requestBody"]["content"]["application/json"]
        validator(request["schema"]).validate(provider["requestBody"]["content"]["application/json"]["example"])
        state = validator(op["responses"]["200"]["content"]["application/json"]["schema"])
        sample = provider["responses"]["200"]["content"]["application/json"]["example"]
        state.validate(sample)
        example = provider["requestBody"]["content"]["application/json"]["example"]
        self.assertFalse(validator(request["schema"]).is_valid({k: v for k, v in example.items() if k != "membershipId"}))
        for key in ("membership", "session"):
            row = dict(sample[key])
            self.assertEqual(row.pop("membershipId"), example["membershipId"])
            self.assertFalse(state.is_valid({**sample, key: row}))
        for key in ("account", "tenant", "membership", "entitlement"):
            state.validate({**sample, key: SAMPLE["blocked"]})
        self.assertFalse(state.is_valid({**sample, "session": SAMPLE["blocked"]}))
        missing = dict(sample["entitlement"])
        del missing["startsAt"]
        self.assertFalse(state.is_valid({**sample, "entitlement": missing}))


if __name__ == "__main__":
    # 显式指定第二份 OpenAPI 时，让同一组提供方样例也通过消费端的校验器。
    if len(sys.argv) == 2:
        SPEC = yaml.safe_load(Path(sys.argv.pop()).read_text())
    unittest.main()
