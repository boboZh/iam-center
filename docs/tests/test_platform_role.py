"""运行 uv run --with pyyaml --with jsonschema docs/tests/test_platform_role.py"""

import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


class PlatformRole(unittest.TestCase):
    def test_tenant_admin_is_read_only_and_cannot_be_assigned(self):
        spec = yaml.safe_load((Path(__file__).resolve().parents[1] / "openapi-v1.yaml").read_text())
        role = spec["components"]["schemas"]["Membership"]["properties"]["iam_role"]
        self.assertTrue(role["readOnly"])
        self.assertEqual(set(role["enum"]), {"MEMBER", "TENANT_ADMIN"})

        tenants = "/api/admin/tenants"
        scope = tenants + "/{tenant_id}"
        requests = [
            (tenants, "post", {"tenant_name": "门店", "tenant_code": "shop"}),
            (scope + "/members", "post", {"phone": "13800000000"}),
            (scope + "/members/{account_id}", "patch", {"member_name": "员工"}),
            (scope + "/invitations", "post", {"phone": "13800000000"}),
            ("/api/invitations/accept", "post", {"invitation_token": "example", "confirm": True}),
        ]
        for path, method, body in requests:
            with self.subTest(path=path, method=method):
                request = spec["paths"][path][method]["requestBody"]
                schema = request["content"]["application/json"]["schema"]
                validator = Draft202012Validator({**schema, "components": spec["components"]})
                validator.validate(body)
                self.assertFalse(validator.is_valid({**body, "iam_role": "TENANT_ADMIN"}))
                self.assertFalse(validator.is_valid({**body, "account_type": "TENANT_ADMIN"}))

    def test_platform_account_collection_is_read_only(self):
        spec = yaml.safe_load((Path(__file__).resolve().parents[1] / "openapi-v1.yaml").read_text())
        self.assertEqual(set(spec["paths"]["/api/admin/accounts"]), {"get"})
        self.assertIn("post", spec["paths"]["/api/admin/tenants"])
        self.assertIn("post", spec["paths"]["/api/admin/accounts/{account_id}/reset-password"])

    def test_super_admin_is_readable_but_not_assignable(self):
        spec = yaml.safe_load((Path(__file__).resolve().parents[1] / "openapi-v1.yaml").read_text())
        self.assertNotIn("/api/admin/accounts/{account_id}/platform-role", spec["paths"])
        operation = spec["paths"]["/api/admin/tenants/{tenant_id}/members/{account_id}"]["patch"]
        request = Draft202012Validator(operation["requestBody"]["content"]["application/json"]["schema"])
        self.assertTrue(request.is_valid({"status": "ACTIVE"}))
        self.assertFalse(request.is_valid({"status": "ACTIVE", "iam_role": "TENANT_ADMIN"}))
        response = Draft202012Validator(spec["components"]["schemas"]["Account"]["properties"]["platform_role"])
        self.assertFalse(request.is_valid({"platform_role": "PLATFORM_SUPER_ADMIN"}))
        self.assertTrue(response.is_valid("PLATFORM_SUPER_ADMIN"))


if __name__ == "__main__":
    unittest.main()
