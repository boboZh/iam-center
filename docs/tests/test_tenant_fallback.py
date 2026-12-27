"""运行 uv run --with pyyaml --with jsonschema docs/tests/test_tenant_fallback.py"""

import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


class TenantFallbackResponses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / "openapi-v1.yaml"
        cls.spec = yaml.safe_load(path.read_text(encoding="utf-8"))

    def check_response(self, path, *, allow_fallback):
        response = self.spec["paths"][path]["post"]["responses"]["200"]
        schema = response["content"]["application/json"]["schema"]
        validator = Draft202012Validator({**schema, "components": self.spec["components"]})
        tokens = {
            "access_token": "access",
            "refresh_token": "refresh",
            "expires_in": 600,
            "token_type": "Bearer",
            "membership_id": "22222222-2222-4222-8222-222222222222",
            "membership_version": 3,
            "tenant_id": "11111111-1111-4111-8111-111111111111",
        }
        validator.validate({**tokens, "tenant_fallback": False})
        self.assertEqual(validator.is_valid({**tokens, "tenant_fallback": True}), allow_fallback)
        self.assertFalse(validator.is_valid(tokens))
        complete = dict(tokens, tenant_fallback=False)
        for field in ("membership_id", "membership_version"):
            self.assertFalse(validator.is_valid({k: v for k, v in complete.items() if k != field}))
        for bad in (0, -1, 9007199254740992, "1", True, 1.5):
            self.assertFalse(validator.is_valid(dict(complete, membership_version=bad)))
        for bad in ("", None, "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"):
            self.assertFalse(validator.is_valid(dict(complete, membership_id=bad)))

    def test_web_membership_is_business_only(self):
        base = dict(access_token="at", refresh_token="rt", token_type="Bearer", expires_in=300)
        tenant = dict(base, tenant_id="11111111-1111-4111-8111-111111111111")
        relation = dict(membership_id="22222222-2222-4222-8222-222222222222", membership_version=1)
        for name in ("AuthorizationCodeTokens", "RefreshTokens"):
            schema = self.spec["components"]["schemas"][name]
            validate = Draft202012Validator({**schema, "components": self.spec["components"]}).is_valid
            extra = dict(id_token="id") if name == "AuthorizationCodeTokens" else {}
            business = dict(tenant, **extra, tenant_fallback=False, scope="openid")
            self.assertTrue(validate({**business, **relation}))
            for management in (dict(base, scope="openid platform"), dict(tenant, scope="openid tenant")):
                self.assertTrue(validate({**management, **extra}))
                for field, value in relation.items():
                    self.assertFalse(validate({**management, **extra, field: value}))
                    self.assertFalse(validate({**business, field: value}))
            for version in (0, 9007199254740992, "1", True):
                self.assertFalse(validate({**business, **relation, "membership_version": version}))

    def test_refresh_and_switch_require_false(self):
        for path in ("/api/auth/refresh", "/api/auth/switch-tenant"):
            with self.subTest(path=path):
                self.check_response(path, allow_fallback=False)

    def test_wechat_login_and_bind_allow_fallback(self):
        for path in ("/api/auth/wechat/login", "/api/auth/wechat/bind"):
            with self.subTest(path=path):
                self.check_response(path, allow_fallback=True)


if __name__ == "__main__":
    unittest.main()
