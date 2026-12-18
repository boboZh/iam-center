"""租户创建、可用性预查和更名的请求与响应契约。"""

import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


class TenantCodeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = yaml.safe_load((Path(__file__).parents[1] / "openapi-v1.yaml").read_text(encoding="utf-8"))
        paths = spec["paths"]
        create = paths["/api/admin/tenants"]["post"]
        check = paths["/api/admin/tenant-code-availability"]["get"]
        rename = paths["/api/admin/tenants/{tenant_id}"]["patch"]

        def validator(schema):
            return Draft202012Validator({**schema, "components": spec["components"]})

        def body(message):
            return validator(message["content"]["application/json"]["schema"])

        cls.create = body(create["requestBody"])
        cls.rename = body(rename["requestBody"])
        cls.query = validator(check["parameters"][0]["schema"])
        cls.result = body(check["responses"]["200"])

    def test_create_requires_both_fields_and_forbids_username(self):
        self.assertFalse(self.create.is_valid({"tenant_name": "门店"}))
        self.assertFalse(self.create.is_valid({"tenant_code": "shop"}))
        self.assertFalse(self.create.is_valid({"tenant_name": "门店", "tenant_code": "shop", "username": "xx"}))

    def test_check_and_create_accept_same_inputs(self):
        valid = ["ab", " SHjd9 ", "a" * 20]
        invalid = [None, "", "a", "a" * 21, "1a", "a_b", "a-b", "a b", "商户",
                   " Admin ", "SYSTEM", "platform", "iam", "root"]
        for code in valid + invalid:
            with self.subTest(code=code):
                self.assertEqual(self.query.is_valid(code), code in valid)
                self.assertEqual(self.create.is_valid({"tenant_name": "门店", "tenant_code": code}), code in valid)

    def test_availability_returns_normalized_values(self):
        result = {"tenant_code": "shjd", "username": "shjd_admin", "available": False}
        self.result.validate(result)
        for code in ["SHjd", " shjd ", "root", "a_b"]:
            self.assertFalse(self.result.is_valid({**result, "tenant_code": code}))

    def test_rename_forbids_code(self):
        self.rename.validate({"tenant_name": "新门店"})
        self.assertFalse(self.rename.is_valid({"tenant_name": "新门店", "tenant_code": "shop"}))
