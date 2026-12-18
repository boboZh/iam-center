"""运行 uv run --with pyyaml --with jsonschema docs/tests/test_client_registration.py"""

import base64
import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


BUSINESS_ID = "cli_8f392ab7e6414d56a703128bcf912530"
ADMIN_ID = "iam-admin-web"
SECRET = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
COMMON = {"client_name": "智能填报", "product_id": "550e8400-e29b-41d4-a716-446655440000"}
WEB = {**COMMON, "client_type": "WEB", "redirect_uris": ["https://example.org/callback"]}
MINI = {
    **COMMON, "client_type": "WECHAT_MINI",
    "wechat_app_id": "wx123", "wechat_app_secret_ref": "WECHAT_REPORT_APP_SECRET",
}


class ClientRegistration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / "openapi-v1.yaml"
        cls.spec = yaml.safe_load(path.read_text(encoding="utf-8"))
        cls.paths = cls.spec["paths"]
        cls.register = cls.paths["/api/admin/clients"]["post"]

    def validator(self, schema):
        return Draft202012Validator({**schema, "components": self.spec["components"]})

    def body(self, message):
        return self.validator(message["content"]["application/json"]["schema"])

    def test_registration_rejects_caller_credentials(self):
        request = self.body(self.register["requestBody"])
        for payload in (WEB, MINI):
            request.validate(payload)
            for extra in ({"client_id": BUSINESS_ID}, {"client_id": ADMIN_ID},
                          {"client_id": ".."}, {"client_secret": SECRET}):
                with self.subTest(kind=payload["client_type"], field=list(extra)):
                    self.assertFalse(request.is_valid({**payload, **extra}))

    def test_registration_returns_business_id_and_web_secret_only(self):
        response = self.body(self.register["responses"]["200"])
        web = {**WEB, "wechat_app_id": None, "wechat_app_secret_ref": None}
        mini = {**MINI, "redirect_uris": []}
        for fields in (web, mini):
            client = {**fields, "status": "ACTIVE", "client_id": BUSINESS_ID}
            payload = {"client": client}
            if fields is web:
                payload["client_secret"] = SECRET
            response.validate(payload)
            self.assertEqual(response.is_valid({"client": client}), fields is mini)
            self.assertEqual(response.is_valid({"client": client, "client_secret": SECRET}), fields is web)
            for invalid in (ADMIN_ID, "form-web", BUSINESS_ID.replace("4d56", "1d56"),
                            BUSINESS_ID.replace("a703", "0703"), BUSINESS_ID + "\n"):
                self.assertFalse(response.is_valid({**payload, "client": {**client, "client_id": invalid}}))

    def test_web_redirect_uris_in_registration_and_list_responses(self):
        registration = self.body(self.register["responses"]["200"])
        listing = self.body(self.paths["/api/admin/clients"]["get"]["responses"]["200"])
        callback = WEB["redirect_uris"][0]
        for uris, expected in (
            ([], False),
            ([callback, callback], False),
            ([callback], True),
            ([callback, "https://example.org/other"], True),
        ):
            web = {
                **WEB, "client_id": BUSINESS_ID, "status": "ACTIVE", "redirect_uris": uris,
                "wechat_app_id": None, "wechat_app_secret_ref": None,
            }
            with self.subTest(response="registration", uris=uris):
                payload = {"client": web, "client_secret": SECRET}
                self.assertEqual(registration.is_valid(payload), expected)
            admin = {**web, "client_id": ADMIN_ID, "product_id": None}
            for client in (web, admin):
                with self.subTest(response="list", client_id=client["client_id"], uris=uris):
                    payload = {"items": [client], "page": 1, "size": 1, "total": 1}
                    self.assertEqual(listing.is_valid(payload), expected)

    def test_web_client_list_product_binding(self):
        response = self.body(self.paths["/api/admin/clients"]["get"]["responses"]["200"])
        web = {**WEB, "status": "ACTIVE", "wechat_app_id": None, "wechat_app_secret_ref": None}
        for client_id, product_id, expected in (
            (ADMIN_ID, None, True),
            (ADMIN_ID, COMMON["product_id"], False),
            (BUSINESS_ID, None, False),
            (BUSINESS_ID, COMMON["product_id"], True),
        ):
            with self.subTest(client_id=client_id, product_id=product_id):
                client = {**web, "client_id": client_id, "product_id": product_id}
                payload = {"items": [client], "page": 1, "size": 1, "total": 1}
                self.assertEqual(response.is_valid(payload), expected)

    def test_management_and_authorization_accept_safe_ids(self):
        prefix = "/api/admin/clients/{client_id}/"
        operations = [self.paths["/oauth2/authorize"]["get"]]
        for suffix, method in (("status", "put"), ("configuration", "put"), ("rotate-secret", "post")):
            operations.append(self.paths[prefix + suffix][method])
        for operation in operations:
            param = next(p for p in operation["parameters"] if p["name"] == "client_id")
            validator = self.validator(param["schema"])
            validator.validate(BUSINESS_ID)
            validator.validate(ADMIN_ID)
            for invalid in (".", "..", "a/b", "a%2Fb", "form-web"):
                self.assertFalse(validator.is_valid(invalid))

    def test_mini_excludes_admin(self):
        for path, field in (("/api/auth/wechat/login", "code"), ("/api/auth/refresh", "refresh_token")):
            request = self.body(self.paths[path]["post"]["requestBody"])
            request.validate({"client_id": BUSINESS_ID, field: "test"})
            self.assertFalse(request.is_valid({"client_id": ADMIN_ID, field: "test"}))

    def test_secret_encoding_and_rotation(self):
        rotation = self.paths["/api/admin/clients/{client_id}/rotate-secret"]["post"]
        response = self.body(rotation["responses"]["200"])
        response.validate({"client_secret": SECRET})
        for invalid in ("", SECRET + "=", SECRET[:-1] + "B", SECRET[:-1]):
            self.assertFalse(response.is_valid({"client_secret": invalid}))
        self.assertFalse(response.is_valid({"client_secret": SECRET, "client_id": BUSINESS_ID}))


if __name__ == "__main__":
    unittest.main()
