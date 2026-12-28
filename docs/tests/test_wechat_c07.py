import json
import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent
SPEC = yaml.safe_load((ROOT.parent / "openapi-v1.yaml").read_text())
FIXTURE = json.loads((ROOT / "fixtures/wechat-c07.json").read_text())


def matches_request(request, response):
    """单行成功包须结合请求模式核对，集合按任职 ID 比对。"""
    rows = response["items"]
    consent = "consent_session_ref" in request
    if sorted(row["membership_id"] for row in rows) != sorted(request["membership_ids"]):
        return False
    return all(("openid" in row) == (not consent and row["status"] == "AVAILABLE") for row in rows)


class WechatContract(unittest.TestCase):
    def test_sample_matches_registration(self):
        registration = ROOT.parents[1] / "deploy/clients/store-copilot/registration.example.json"
        mini = json.loads(registration.read_text())["mini"]
        for sample in FIXTURE.values():
            self.assertEqual(sample["request"]["client_id"], mini["client_id"])
            self.assertEqual(sample["response"]["app_id"], mini["wechat_app_id"])

    def operation(self, path, sample):
        self.assertEqual(set(SPEC["paths"][path]), {"post"})
        op = SPEC["paths"][path]["post"]
        self.assertEqual(op["security"], [{"Service": []}])
        self.assertEqual(set(op["responses"]), {"200", "400", "401", "403", "429", "503"})
        for status, code in [("400", "INVALID_REQUEST"), ("401", "INVALID_CREDENTIALS"),
                             ("403", "ACCESS_DENIED"), ("429", "RATE_LIMITED"), ("503", "AUTH_STATE_UNAVAILABLE")]:
            ref = op["responses"][status]["$ref"].split("/")[-1]
            error = SPEC["components"]["responses"][ref]
            self.assertEqual(error["headers"]["Cache-Control"]["schema"]["const"], "no-store")
            if status == "429":
                self.assertTrue(error["headers"]["Retry-After"]["required"])
            schema = error["content"]["application/json"]["schema"]
            check = Draft202012Validator({**schema, "components": SPEC["components"]})
            example = dict(code=code, message="示例", request_id="77777777-7777-4777-8777-777777777777")
            check.validate(example)
            self.assertFalse(check.is_valid(dict(example, request_id="bad")))
            self.assertFalse(check.is_valid(dict(example, code="INTERNAL_ERROR")))
            self.assertEqual(check.is_valid(dict(example, code="PRODUCT_NOT_SUBSCRIBED")),
                             status == "403" and path.endswith("/resolve"))
        response = op["responses"]["200"]
        self.assertEqual(response["headers"]["Cache-Control"]["schema"]["const"], "no-store")
        validators = []
        for part, key in [(op["requestBody"], "request"), (response, "response")]:
            schema = part["content"]["application/json"]["schema"]
            validator = Draft202012Validator({**schema, "components": SPEC["components"]})
            validator.validate(sample[key])
            invalid = sample["invalid" + key.title()]
            if key == "response" and "membership_ids" in sample["request"]:
                self.assertTrue(matches_request(sample["request"], sample[key]))
                self.assertFalse(validator.is_valid(invalid) and matches_request(sample["request"], invalid))
            else:
                self.assertFalse(validator.is_valid(invalid))
            self.assertFalse(validator.is_valid(dict(sample[key], extra=True)))
            validators.append(validator)
        return validators

    def test_token(self):
        sample = FIXTURE["token"]
        request, response = self.operation("/internal/iam/wechat/access-token", sample)
        version = sample["response"]["token_version"]
        request.validate(dict(sample["request"], rejected_version=version))
        for invalid in [None, 1, version.upper(), "1-1-1-1-1"]:
            self.assertFalse(request.is_valid(dict(sample["request"], rejected_version=invalid)))
        for invalid in ["1", False, 9007199254740992]:
            self.assertFalse(response.is_valid(dict(sample["response"], expires_in=invalid)))
        for field in ("access_token", "app_id"):
            self.assertFalse(response.is_valid({**sample["response"], field: "  "}))

    def test_recipients(self):
        path = "/internal/iam/tenants/{tenant_id}/wechat/recipients/resolve"
        for mode in ("consent", "delivery"):
            sample = FIXTURE[mode]
            request, response = self.operation(path, sample)
            ids = sample["request"]["membership_ids"]
            rows = sample["response"]["items"]
            self.assertCountEqual(ids, [item["membership_id"] for item in rows])
            for row in rows:
                self.assertEqual("openid" in row, mode == "delivery" and row["status"] == "AVAILABLE")
            self.assertFalse(matches_request(sample["request"], {"items": rows + rows[:1]}))
            self.assertFalse(matches_request(sample["request"], {"items": rows[1:]}))
            if mode == "delivery":
                missing_openid = [dict(row) for row in rows]
                missing_openid[-1].pop("openid")
                self.assertFalse(matches_request(sample["request"], {"items": missing_openid}))
                self.assertFalse(response.is_valid(dict(sample["response"], items=missing_openid)))
            for invalid in [None, "A" * 64, "a" * 63, 123]:
                self.assertFalse(request.is_valid(dict(sample["request"], consent_session_ref=invalid)))
            for invalid in [[], ids * 2, ["1-1-1-1-1"], [f"{i:08x}-0000-4000-8000-000000000000" for i in range(201)]]:
                self.assertFalse(request.is_valid(dict(sample["request"], membership_ids=invalid)))
            for row in [dict(membership_id=ids[0], status="AVAILABLE"),
                        dict(membership_id=ids[0], status="UNAVAILABLE", openid="bad")]:
                self.assertFalse(response.is_valid(dict(sample["response"], items=[row])))
