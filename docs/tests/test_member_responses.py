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
        cls.spec = spec
        cls.search = response_validator(spec, members, "get")
        cls.batch = response_validator(spec, members + "/batch", "post")
        active = members + "/active-batch"
        cls.operation = spec["paths"][active]["post"]
        cls.eligibility = response_validator(spec, active, "post")

    def test_admin_rows_and_versioned_writes_are_separate_from_own_membership(self):
        root = "/api/admin/tenants/{tenant_id}"
        page = response_validator(self.spec, root + "/members", "get")
        own = Draft202012Validator(self.spec["components"]["schemas"]["Membership"])
        old = dict(member("ACTIVE"), member_name=None, iam_role="MEMBER", joined_at=100)
        extra = dict(membership_id="22222222-2222-4222-8222-222222222222", membership_version=1, admin_candidate=True)
        row = {**old, **extra}
        envelope = dict(items=[row], page=1, size=20, total=1)
        page.validate(envelope)
        own.validate(old)
        self.assertFalse(own.is_valid(row))
        for field in extra:
            self.assertFalse(page.is_valid(dict(envelope, items=[{k: v for k, v in row.items() if k != field}])))
        self.assertNotIn(root + "/members/{account_id}", self.spec["paths"])
        operations = self.spec["paths"][root + "/memberships/{membership_id}"]
        self.assertEqual(set(operations), {"patch", "delete"})
        for operation in operations.values():
            version, = [p for p in operation["parameters"] if p["in"] == "query"]
            self.assertTrue(version["required"])
            self.assertEqual(version["name"], "expected_version")
            validator = Draft202012Validator(version["schema"])
            for bad in (0, -1, 1.5, 9007199254740992, None, True):
                self.assertFalse(validator.is_valid(bad))
            validator.validate(9007199254740991)

    def test_product_admin_roster_is_distinct_from_candidates(self):
        path = "/api/admin/tenants/{tenant_id}/subscribed-products"
        product = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        mid = "44444444-4444-4444-8444-444444444444"
        products = response_validator(self.spec, path, "get")
        item = dict(product_id=product, product_code="FORM", product_name="智能填报",
                    starts_at=1800000000, expires_at=None, admin_count=1)
        products.validate(dict(items=[item]))
        for bad in (dict(admin_count=-1), dict(product_code="IAM_ADMIN"), dict(price=1)):
            self.assertFalse(products.is_valid(dict(items=[{**item, **bad}])))
        path += "/{product_id}/admins"
        req = self.spec["paths"][path]["put"]["requestBody"]["content"]["application/json"]["schema"]
        validator = Draft202012Validator({**req, "components": self.spec["components"]})
        valid = dict(roster_version=1, membership_ids=[mid])
        validator.validate(valid)
        validator.validate(dict(valid, membership_ids=[]))
        for bad in (dict(membership_ids=[mid, mid]), dict(roster_version=0), dict(account_id=mid)):
            self.assertFalse(validator.is_valid({**valid, **bad}))
        row = dict(membership_id=mid, account_id=member("ACTIVE")["account_id"], display_name="林禾",
                   membership_status="DISABLED", account_status="ACTIVE", admin_version=2)
        for method in ("get", "put"):
            response = response_validator(self.spec, path, method)
            roster = dict(product_id=product, roster_version=2, items=[row])
            response.validate(roster)
            self.assertFalse(response.is_valid(dict(roster, items=[dict(row, membership_status="REMOVED")])))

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
        row = dict(member("ACTIVE"), membership_id="44444444-4444-4444-8444-444444444444")
        page = {"page": 1, "size": 20, "total": 1, "items": [row]}
        self.assertFalse(self.search.is_valid(dict(page, items=[member("ACTIVE")])))
        self.search.validate(page)
        for status in ("DISABLED", "REMOVED", "UNKNOWN"):
            with self.subTest(status=status):
                self.assertFalse(self.search.is_valid({**page, "items": [dict(row, member_status=status)]}))

    def test_batch_preserves_historical_statuses(self):
        for status in ("ACTIVE", "DISABLED", "REMOVED"):
            with self.subTest(status=status):
                self.batch.validate([member(status)])
        self.assertFalse(self.batch.is_valid([member("UNKNOWN")]))


if __name__ == "__main__":
    unittest.main()
