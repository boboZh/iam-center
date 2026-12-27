from pathlib import Path
import unittest
import yaml
from jsonschema import Draft202012Validator


class InvitationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = yaml.safe_load((Path(__file__).resolve().parents[1] / "openapi-v1.yaml").read_text())
        cls.paths = cls.spec["paths"]
        cls.admin = "/api/admin/tenants/{tenant_id}/invitations"

    def request(self, path):
        body = self.paths[path]["post"]["requestBody"]["content"]["application/json"]["schema"]
        return Draft202012Validator({**body, "components": self.spec["components"]})

    def test_purpose_specific_inputs(self):
        validator = self.request("/api/auth/sms/send")
        for purpose, fields in (("LOGIN", {"phone": "13800000000"}), ("RESET_PASSWORD", {"phone": "13800000000"}),
                                ("SET_PASSWORD", {}), ("ACCEPT_INVITATION", {"invitation_token": "secret"})):
            validator.validate({"purpose": purpose, **fields})
            self.assertFalse(validator.is_valid({"purpose": purpose, **fields, "account_id": "forged"}))
        for body in [{"purpose": "ADMIN"}, {"purpose": "LOGIN"}, {"purpose": "SET_PASSWORD", "phone": "13800000000"},
                     {"purpose": "ACCEPT_INVITATION", "phone": "13800000000"}]:
            self.assertFalse(validator.is_valid(body))

    def test_operations(self):
        count = 0
        for path, methods in self.paths.items():
            if path.startswith((self.admin, "/api/auth/password/", "/api/auth/sms/", "/api/auth/login/sms", "/api/invitations/")):
                for op in methods.values():
                    count += 1
                    security = {"AT": []} if path.startswith(self.admin) else {"Portal": [], "CSRF": []}
                    self.assertEqual(op["security"], [security])
                    self.assertTrue({"400", "401", "403", "429", "503"} <= op["responses"].keys())
        self.assertEqual(count, 10)
        self.assertEqual(set(self.paths[self.admin.replace("invitations", "members")]), {"get"})

    def test_reset_only_issues_admin_credentials(self):
        reset = self.paths["/api/admin/accounts/{account_id}/reset-password"]["post"]
        response = reset["responses"]["200"]["content"]["application/json"]
        validator = Draft202012Validator(response["schema"])
        validator.validate(response["examples"]["administrator"]["value"])
        self.assertFalse(validator.is_valid({"initial_password": "example", "must_change_password": False}))

    def test_targets(self):
        create = self.request(self.admin)
        phone = {"phone": "13800000000"}
        ids = ["550e8400-e29b-41d4-a716-44665544000" + n for n in "12"]
        create.validate(dict(phone, target_product_ids=ids))
        create.validate(dict(phone, target_product_ids=[]))
        create.validate(dict(phone, target_product_id=ids[0]))
        for bad in (None, ids[0], ids * 2, [None], ["bad"]):
            self.assertFalse(create.is_valid(dict(phone, target_product_ids=bad)))
        self.assertFalse(create.is_valid(dict(phone, target_product_id=ids[0], target_product_ids=ids)))

    def test_preview_and_confirmation(self):
        schema = self.paths["/api/invitations/preview"]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertEqual(set(schema["properties"]), {"tenant_name", "phone_masked", "products", "expires_at",
                                                    "identity_status", "current_phone_masked"})
        preview = Draft202012Validator(schema)
        sample = dict(tenant_name="企业", phone_masked="138****5678", products=[], expires_at=1)
        preview.validate(dict(sample, identity_status="MATCH"))
        mismatch = dict(sample, identity_status="MISMATCH")
        preview.validate(dict(mismatch, current_phone_masked="139****1234"))
        self.assertFalse(preview.is_valid(mismatch))
        self.assertFalse(preview.is_valid(dict(mismatch, current_phone_masked="13900001234")))
        self.assertFalse(preview.is_valid(dict(sample, identity_status="MATCH", current_phone_masked="139****1234")))
        accept = self.request("/api/invitations/accept")
        body = {"confirm": True, "invitation_token": "secret"}
        accept.validate(body)
        accept.validate({**body, "code": "012345"})
        for bad in ({"confirm": False}, {"code": "12345"}, {"phone": "13800000000"}):
            self.assertFalse(accept.is_valid({**body, **bad}))

    def test_product_handoff_and_grant(self):
        response = self.paths["/api/invitations/accept"]["post"]["responses"]["200"]["content"]["application/json"]
        schema = response["schema"]
        result = Draft202012Validator(schema)
        result.validate(response["example"])
        tenant = "550e8400-e29b-41d4-a716-446655440000"
        joined = {"tenant_id": tenant, "next": "JOINED"}
        base = {"product_name": "填报", "product_code": "FORM"}
        result.validate(dict(joined, products=[]))
        handoff = dict(base, next="OPEN_PRODUCT", entry_url="https://form.example.com", invitation_context="A"*43)
        unavailable = dict(base, product_code="OTHER", next="UNAVAILABLE", reason="PRODUCT_NOT_SUBSCRIBED")
        result.validate(dict(joined, products=[handoff, unavailable]))
        for change in ({"entry_url": "http://bad"}, {"invitation_context": "bad"}, {"next": "JOINED"},
                       {"tenant_id": tenant}):
            self.assertFalse(result.is_valid(dict(joined, products=[{**handoff, **change}])))
        for change in ({"reason": "LOCAL_USER_NOT_AUTHORIZED"}, {"entry_url": "https://form.example.com"}):
            self.assertFalse(result.is_valid(dict(joined, products=[{**unavailable, **change}])))
        params = self.paths["/oauth2/authorize"]["get"]["parameters"]
        self.assertEqual(next(p for p in params if p["name"] == "invitation_context")["schema"],
                         schema["properties"]["products"]["items"]["oneOf"][0]["properties"]["invitation_context"])
        grant = self.paths["/internal/iam/tenants/{tenant_id}/members/{account_id}/invitation-grant"]["get"]
        self.assertEqual(grant["security"], [{"Service": []}])
        body = Draft202012Validator(grant["responses"]["200"]["content"]["application/json"]["schema"])
        body.validate({"invitation_id": tenant})
        body.validate({"invitation_id": None})
        self.assertFalse(body.is_valid({"invitation_id": tenant, "role": "ADMIN"}))

    def test_self_only_and_local_refs(self):
        me = self.paths["/api/iam/me"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertIn("password_set", me["required"])
        self.assertNotIn("password_set", self.spec["components"]["schemas"]["Account"]["properties"])
        def check(obj):
            if isinstance(obj, dict):
                if "$ref" in obj:
                    target = self.spec
                    for part in obj["$ref"].split("/")[1:]:
                        target = target[part]
                for value in obj.values():
                    check(value)
            if isinstance(obj, list):
                for value in obj:
                    check(value)
        check(self.spec)
