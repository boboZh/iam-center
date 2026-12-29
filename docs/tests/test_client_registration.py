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
    "wechat_app_id": "wx123", "wechat_app_secret": "mock-secret",
}


MINI_RESPONSE = {key: value for key, value in MINI.items() if key != "wechat_app_secret"}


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

    def test_product_web_entry_patch(self):
        patch = self.paths["/api/admin/products/{product_id}"]["patch"]
        validator = self.validator(patch["requestBody"]["content"]["application/json"]["schema"])
        entry = {"default_web_client_id": BUSINESS_ID, "entry_url": "https://example.org/start"}
        validator.validate(entry)
        validator.validate(dict.fromkeys(entry))
        validator.validate({"status": "ACTIVE"})
        for key in entry:
            self.assertFalse(validator.is_valid({key: entry[key]}))
            self.assertFalse(validator.is_valid({**entry, key: None}))
        for url in ("http://example.org", "https://example.org/?x", "https://example.org/#x"):
            self.assertFalse(validator.is_valid({**entry, "entry_url": url}))

    def test_registration_rejects_caller_credentials_and_status(self):
        request = self.body(self.register["requestBody"])
        for payload in (WEB, MINI):
            request.validate(payload)
            for extra in ({"client_id": BUSINESS_ID}, {"client_id": ADMIN_ID},
                          {"client_id": ".."}, {"client_secret": SECRET}, {"status": "ACTIVE"}):
                with self.subTest(kind=payload["client_type"], field=list(extra)):
                    self.assertFalse(request.is_valid({**payload, **extra}))

    def test_wechat_secret_is_required_and_write_only(self):
        register = self.body(self.register["requestBody"])
        replace = self.body(self.paths["/api/admin/clients/{client_id}/configuration"]["put"]["requestBody"])
        for schema, base in ((register, MINI_RESPONSE), (replace, {"wechat_app_id": "wx123"})):
            schema.validate({**base, "wechat_app_secret": "a" * 32})
            self.assertFalse(schema.is_valid({**base, "wechat_app_secret_ref": "OLD_REF"}))
            self.assertFalse(schema.is_valid(base))
            for invalid in ("", None, "a b", "a\n", "KEY=value"):
                self.assertFalse(schema.is_valid({**base, "wechat_app_secret": invalid}))

    def test_registration_returns_business_id_and_web_secret_only(self):
        response = self.body(self.register["responses"]["200"])
        web = {**WEB, "wechat_app_id": None}
        mini = {**MINI_RESPONSE, "redirect_uris": []}
        for fields in (web, mini):
            client = {**fields, "client_id": BUSINESS_ID}
            payload = {"client": client}
            if fields is web:
                payload["client_secret"] = SECRET
            response.validate(payload)
            self.assertFalse(response.is_valid({**payload, "client": {**client, "wechat_app_secret": "mock-secret"}}))
            self.assertFalse(response.is_valid({**payload, "client": {**client, "status": "ACTIVE"}}))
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
                **WEB, "client_id": BUSINESS_ID, "redirect_uris": uris,
                "wechat_app_id": None,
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
        web = {**WEB, "wechat_app_id": None}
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

    def test_client_list_excludes_status_for_all_client_types(self):
        listing = self.body(self.paths["/api/admin/clients"]["get"]["responses"]["200"])
        web = {**WEB, "client_id": BUSINESS_ID, "wechat_app_id": None}
        admin = {**web, "client_id": ADMIN_ID, "product_id": None}
        mini = {**MINI_RESPONSE, "client_id": BUSINESS_ID, "redirect_uris": []}
        for client in (web, admin, mini):
            with self.subTest(client_id=client["client_id"], kind=client["client_type"]):
                page = {"items": [client], "page": 1, "size": 1, "total": 1}
                listing.validate(page)
                self.assertFalse(listing.is_valid({**page, "items": [{**client, "status": "DISABLED"}]}))

    def test_status_controls_remain_on_products_and_subscriptions(self):
        self.assertNotIn("/api/admin/clients/{client_id}/status", self.paths)
        product = self.body(self.paths["/api/admin/products/{product_id}"]["patch"]["requestBody"])
        path = "/api/admin/tenants/{tenant_id}/subscriptions/{product_id}"
        subscription = self.body(self.paths[path]["put"]["requestBody"])
        for status in ("ACTIVE", "DISABLED"):
            product.validate({"status": status})
            subscription.validate({"status": status, "starts_at": 0, "expires_at": None, "expected_version": 0})

    def test_subscription_versions_on_create_update_and_list(self):
        path = "/api/admin/tenants/{tenant_id}/subscriptions"
        put = self.paths[path + "/{product_id}"]["put"]
        request = self.body(put["requestBody"])
        response = self.body(put["responses"]["200"])
        listing = self.body(self.paths[path]["get"]["responses"]["200"])
        fields = {"status": "ACTIVE", "starts_at": 0, "expires_at": None}
        self.assertFalse(request.is_valid(fields))
        for version in (0, 1, 9007199254740991):
            request.validate({**fields, "expected_version": version})
        for invalid in (None, False, -1, "1", 1.5, 9007199254740992):
            self.assertFalse(request.is_valid({**fields, "expected_version": invalid}))
        item = {**fields, "product_id": COMMON["product_id"]}
        for row in (item, {**item, "entitlement_version": 0}, {**item, "entitlement_version": 9007199254740992},
                    {**item, "entitlement_version": 1}, {**item, "entitlement_version": 9007199254740991}):
            valid = row.get("entitlement_version") in (1, 9007199254740991)
            self.assertEqual(response.is_valid(row), valid)
            self.assertEqual(listing.is_valid({"items": [row], "page": 1, "size": 1, "total": 1}), valid)

    def test_management_and_authorization_accept_safe_ids(self):
        prefix = "/api/admin/clients/{client_id}/"
        operations = [self.paths["/oauth2/authorize"]["get"]]
        for suffix, method in (("configuration", "put"), ("rotate-secret", "post")):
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

    def test_mini_product_and_identity_come_from_registration_and_wechat(self):
        requests = {
            "login": {"client_id": BUSINESS_ID, "code": "login-code"},
            "bind": {"binding_ticket": "ticket", "phone_code": "phone-code"},
        }
        for action, payload in requests.items():
            request = self.body(self.paths[f"/api/auth/wechat/{action}"]["post"]["requestBody"])
            request.validate(payload)
            for field in ("product_id", "product_code", "app_id", "openid", "unionid", "phone"):
                with self.subTest(action=action, field=field):
                    self.assertFalse(request.is_valid({**payload, field: "forged"}))
        bind = self.body(self.paths["/api/auth/wechat/bind"]["post"]["requestBody"])
        self.assertFalse(bind.is_valid({**requests["bind"], "client_id": BUSINESS_ID}))

    def test_secret_encoding_and_rotation(self):
        rotation = self.paths["/api/admin/clients/{client_id}/rotate-secret"]["post"]
        response = self.body(rotation["responses"]["200"])
        response.validate({"client_secret": SECRET})
        for invalid in ("", SECRET + "=", SECRET[:-1] + "B", SECRET[:-1]):
            self.assertFalse(response.is_valid({"client_secret": invalid}))
        self.assertFalse(response.is_valid({"client_secret": SECRET, "client_id": BUSINESS_ID}))


if __name__ == "__main__":
    unittest.main()
