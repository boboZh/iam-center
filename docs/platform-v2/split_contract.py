"""Produce isolated OpenAPI 3.1 documents from the reviewed V2 design package."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

import yaml
from openapi_spec_validator import validate

SOURCE = "a4af7a2e73f7b874ab0abf374f117bdfbf1e2e070a8a85585d5dc66e6100d186"
VERSION = "3.0.0-draft.3"
SERVICES = {
    "publisher": ("/internal/publisher/v2/",),
    "workspace": ("/api/v2/workspace", "/api/v2/tenants/"),
    "internal": ("/internal/iam/v2/",),
    "me": ("/api/v2/me",),
}
# 03-contract.md §4. OAuth endpoints keep their original error envelope.
ERRORS = {
    "INVALID_REQUEST": 400,
    "SESSION_REVOKED": 401,
    "REAUTH_REQUIRED": 401,
    "ACCESS_DENIED": 403,
    "PRODUCT_NOT_SUBSCRIBED": 403,
    "SCOPE_DENIED": 403,
    "NOT_FOUND": 404,
    "VERSION_CONFLICT": 409,
    "ROLE_CONTEXT_CHANGED": 409,
    "CURSOR_STALE": 409,
    "REQUEST_CONFLICT": 409,
    "RATE_LIMITED": 429,
    "AUTH_STATE_UNAVAILABLE": 503,
    "INTERNAL_ERROR": 500,
}


def subset(source, name):
    """Keep only the transitive closure of references and named security schemes."""
    paths = {p: ops for p, ops in source["paths"].items() if p.startswith(SERVICES[name])}
    components = {}

    def include(group, key):
        bucket = components.setdefault(group, {})
        if key not in bucket:
            bucket[key] = source["components"][group][key]
            visit(bucket[key])

    def visit(value):
        if isinstance(value, list):
            for item in value:
                visit(item)
        if isinstance(value, dict):
            if "$ref" in value:
                prefix, section, group, key = value["$ref"].split("/")
                if (prefix, section) != ("#", "components"):
                    raise ValueError(value["$ref"])
                include(group, key)
            for child in value.values():
                visit(child)

    visit(paths)
    for operations in paths.values():
        for operation in operations.values():
            for option in operation["security"]:
                for scheme in option:
                    include("securitySchemes", scheme)
    spec = {
        "openapi": source["openapi"],
        "info": {"title": "公共底座 V2 · " + name, "version": VERSION,
                 "description": "隔离联调草案，错误映射见同目录 errors.json。"},
        "paths": paths,
        "components": components,
    }
    validate(spec)
    return spec


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def generate(source_path):
    raw = source_path.read_bytes()
    if sha256(raw).hexdigest() != SOURCE:
        raise ValueError("Unexpected OpenAPI source digest")
    source = yaml.safe_load(raw)
    if source["info"]["version"] != VERSION:
        raise ValueError("Unexpected version")
    if set(source["components"]["schemas"]["Error"]["properties"]["code"]["enum"]) != set(ERRORS):
        raise ValueError("Incomplete error map")
    for path in source["paths"]:
        if sum(path.startswith(prefixes) for prefixes in SERVICES.values()) != 1:
            raise ValueError("Ambiguous or missing service for " + path)
    files = {"errors.json": encode(ERRORS)}
    for service in SERVICES:
        files[service + ".json"] = encode(subset(source, service))
    return files


def bundle(files, names):
    selected = {name: files[name] for name in names}
    selected["lock.json"] = encode({
        "version": VERSION,
        "source_sha256": SOURCE,
        "files": {k: sha256(v).hexdigest() for k, v in selected.items()},
    })
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path, help="New directory outside the repositories")
    args = parser.parse_args()
    files = generate(args.source)
    # The consumer also owns the catalog manifest submitted at release time.
    outputs = {
        "iam": bundle(files, ["publisher.json", "workspace.json", "internal.json", "errors.json"]),
        "store": bundle(files, ["publisher.json", "internal.json", "me.json", "errors.json"]),
    }
    args.output.mkdir()
    for service, contents in outputs.items():
        directory = args.output / service
        directory.mkdir()
        for name, content in contents.items():
            (directory / name).write_bytes(content)


if __name__ == "__main__":
    main()
