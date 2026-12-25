"""IAM 提供方 V1 样例与部署摘录检查。无需相邻的消费端仓库。"""
import importlib.util
import json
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
                service = config["iam"]["internal"]["services"][0]
                self.assertEqual(set(service), set(self.data["iam"]["internal"]["services"][0]))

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

    def test_internal_service_contract(self):
        paths = SPEC["paths"]
        directory = "/internal/iam/tenants/{tenant_id}/members"
        self.assertEqual(SPEC["components"]["securitySchemes"]["Service"]["type"], "mutualTLS")
        for path in (directory, directory + "/batch", directory + "/{account_id}/invitation-grant",
                     "/internal/iam/auth-state"):
            for operation in paths[path].values():
                self.assertEqual(operation["security"], [{"Service": []}])
        grant = paths[directory + "/{account_id}/invitation-grant"]["get"]["responses"]["200"]
        validator(grant["content"]["application/json"]["schema"]).validate(SAMPLE["grant"])
        validator(SPEC["components"]["schemas"]["ActiveMember"]).validate(SAMPLE["member"])
        op = paths["/internal/iam/auth-state"]["post"]
        provider = registration.SPEC["paths"]["/internal/iam/auth-state"]["post"]
        request = op["requestBody"]["content"]["application/json"]
        validator(request["schema"]).validate(provider["requestBody"]["content"]["application/json"]["example"])
        state = validator(op["responses"]["200"]["content"]["application/json"]["schema"])
        sample = provider["responses"]["200"]["content"]["application/json"]["example"]
        state.validate(sample)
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
