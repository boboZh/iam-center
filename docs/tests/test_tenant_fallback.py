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
            "tenant_id": "11111111-1111-4111-8111-111111111111",
        }
        validator.validate({**tokens, "tenant_fallback": False})
        self.assertEqual(validator.is_valid({**tokens, "tenant_fallback": True}), allow_fallback)
        self.assertFalse(validator.is_valid(tokens))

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
