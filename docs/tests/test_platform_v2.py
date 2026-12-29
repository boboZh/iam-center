"""V2 documents are versioned separately from the published v1 contract."""
from hashlib import sha256
import json
from pathlib import Path
import unittest


DOCS = Path(__file__).resolve().parents[1] / "platform-v2" / "contracts"


class ProviderV2(unittest.TestCase):
    def test_source_and_files_are_pinned(self):
        raw = (DOCS / "lock.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(),
                         "ea8dccb3639b2e6fa764c3920c0491bc3bfe1c90ea53388559a1dd21df607494")
        lock = json.loads(raw)
        self.assertEqual(lock["version"], "3.0.0-draft.3")
        self.assertEqual(set(lock["files"]), {"workspace.json", "publisher.json", "internal.json", "errors.json"})
        for name, digest in lock["files"].items():
            self.assertEqual(sha256((DOCS / name).read_bytes()).hexdigest(), digest, name)

    def test_service_boundaries(self):
        errors = json.loads((DOCS / "errors.json").read_bytes())
        seen = set()
        for name, count, scheme, prefix in [
            ("publisher", 1, "Publisher", "/internal/publisher/v2/"),
            ("workspace", 26, "Workspace", "/api/v2/"),
            ("internal", 12, "Service", "/internal/iam/v2/"),
        ]:
            spec = json.loads((DOCS / (name + ".json")).read_bytes())
            self.assertEqual(spec["info"]["version"], "3.0.0-draft.3")
            components = spec["components"]
            self.assertEqual(set(components["securitySchemes"]), {scheme})
            self.assertEqual(set(components["schemas"]["Error"]["properties"]["code"]["enum"]), set(errors))
            self.assertEqual(sum(map(len, spec["paths"].values())), count)
            for path, methods in spec["paths"].items():
                self.assertTrue(path.startswith(prefix))
                for method, op in methods.items():
                    self.assertNotIn(op["operationId"], seen)
                    seen.add(op["operationId"])
                    self.assertEqual(op["security"], [{scheme: []}])
                    self.assertEqual(op["responses"]["default"], {"$ref": "#/components/responses/Failure"})
                    if scheme == "Workspace" and method != "get":
                        refs = {p.get("$ref", "") for p in op["parameters"]}
                        self.assertIn("#/components/parameters/Csrf", refs)
                        self.assertIn("#/components/parameters/Context", refs)
