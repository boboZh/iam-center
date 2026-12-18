"""运行 uv run --with pyyaml --with jsonschema docs/tests/test_oauth_token_errors.py"""

import unittest
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator


def token_validator(status):
    path = Path(__file__).resolve().parents[1] / "openapi-v1.yaml"
    spec = yaml.safe_load(path.read_text(encoding="utf-8"))
    responses = spec["paths"]["/oauth2/token"]["post"]["responses"]
    schema = responses[status]["content"]["application/json"]["schema"]
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class TokenErrors(unittest.TestCase):
    def test_client_authentication(self):
        validator = token_validator("401")
        validator.validate({"error": "invalid_client", "code": "INVALID_CREDENTIALS"})
        for code in ("REFRESH_REPLAY_DETECTED", "INVALID_TOKEN", "INVALID_REQUEST"):
            with self.subTest(code=code):
                self.assertFalse(validator.is_valid({"error": "invalid_client", "code": code}))
        self.assertFalse(validator.is_valid({"error": "invalid_grant", "code": "INVALID_CREDENTIALS"}))

    def test_refresh_replay(self):
        validator = token_validator("400")
        validator.validate({"error": "invalid_grant", "code": "REFRESH_REPLAY_DETECTED"})
        validator.validate({"error": "invalid_grant", "code": "INVALID_PKCE"})
        validator.validate({"error": "invalid_request", "code": "INVALID_REQUEST"})
        for error in ("invalid_request", "unsupported_grant_type", "unauthorized_client", "invalid_scope", "invalid_client"):
            with self.subTest(error=error):
                self.assertFalse(validator.is_valid({"error": error, "code": "REFRESH_REPLAY_DETECTED"}))


if __name__ == "__main__":
    unittest.main()
