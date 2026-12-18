"""运行 uv run --with pyyaml --with jsonschema docs/tests/test_member_responses.py"""

import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


def response_validator(spec, path, method):
    response = spec["paths"][path][method]["responses"]["200"]
    schema = response["content"]["application/json"]["schema"]
    # 保留文档根部的 components，供响应中的本地引用解析。
    return Draft202012Validator({**schema, "components": spec["components"]})


def member(status):
    return {
        "account_id": "11111111-1111-4111-8111-111111111111",
        "display_name": "测试成员",
        "phone_masked": "138****1234",
        "member_status": status,
    }


class MemberResponses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / "openapi-v1.yaml"
        spec = yaml.safe_load(path.read_text(encoding="utf-8"))
        members = "/internal/iam/tenants/{tenant_id}/members"
        cls.search = response_validator(spec, members, "get")
        cls.batch = response_validator(spec, members + "/batch", "post")

    def test_search_only_accepts_active_members(self):
        page = {"page": 1, "size": 20, "total": 1, "items": [member("ACTIVE")]}
        self.search.validate(page)
        for status in ("DISABLED", "REMOVED", "UNKNOWN"):
            with self.subTest(status=status):
                self.assertFalse(self.search.is_valid({**page, "items": [member(status)]}))

    def test_batch_preserves_historical_statuses(self):
        for status in ("ACTIVE", "DISABLED", "REMOVED"):
            with self.subTest(status=status):
                self.batch.validate([member(status)])
        self.assertFalse(self.batch.is_valid([member("UNKNOWN")]))


if __name__ == "__main__":
    unittest.main()
