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
        active = members + "/active-batch"
        cls.operation = spec["paths"][active]["post"]
        cls.eligibility = response_validator(spec, active, "post")

    def test_eligibility_requires_exact_distinct_ids_and_service_identity(self):
        self.assertEqual(self.operation["security"], [{"Service": []}])
        self.assertIn("503", self.operation["responses"])
        request = Draft202012Validator(self.operation["requestBody"]["content"]["application/json"]["schema"])
        ids = [f"aaaa0000-0000-4000-8000-{i:012d}" for i in range(201)]
        request.validate({"account_ids": ids[:1]})
        request.validate({"account_ids": ids[:200]})
        for invalid in ([], ids, ids[:1] * 2, ["bad"], [ids[0].upper()]):
            self.assertFalse(request.is_valid({"account_ids": invalid}))
        self.assertFalse(request.is_valid({"account_ids": ids[:1], "product_code": "FORM"}))

    def test_eligibility_only_returns_id_and_name(self):
        person = member("ACTIVE")
        item = {key: person[key] for key in ("account_id", "display_name")}
        self.eligibility.validate({"items": []})
        self.eligibility.validate({"items": [item]})
        for invalid in ([item], {}, {"items": [person]}, {"items": [item, item]},
                        {"items": [{"account_id": item["account_id"]}]}, {"items": [], "total": 0}):
            self.assertFalse(self.eligibility.is_valid(invalid))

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
