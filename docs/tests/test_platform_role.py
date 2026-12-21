"""运行 uv run --with pyyaml --with jsonschema docs/tests/test_platform_role.py"""

import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


class PlatformRole(unittest.TestCase):
    def test_super_admin_is_readable_but_not_assignable(self):
        spec = yaml.safe_load((Path(__file__).resolve().parents[1] / "openapi-v1.yaml").read_text())
        operation = spec["paths"]["/api/admin/accounts/{account_id}/platform-role"]["put"]
        request = Draft202012Validator(operation["requestBody"]["content"]["application/json"]["schema"])
        response = Draft202012Validator(spec["components"]["schemas"]["Account"]["properties"]["platform_role"])
        self.assertFalse(request.is_valid({"platform_role": "PLATFORM_SUPER_ADMIN"}))
        self.assertTrue(response.is_valid("PLATFORM_SUPER_ADMIN"))
        for role in ("PLATFORM_ADMIN", "PLATFORM_AUDITOR", None):
            self.assertTrue(request.is_valid({"platform_role": role}))


if __name__ == "__main__":
    unittest.main()
