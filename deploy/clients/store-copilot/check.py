"""只读核对分环境登记摘录，使用 IAM OpenAPI，禁止输入密钥和令牌。"""
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator, FormatChecker


SPEC = yaml.safe_load((Path(__file__).resolve().parents[3] / "docs/openapi-v1.yaml").read_text())


class Mismatch(ValueError):
    """只允许输出由校验器指定的字段名。"""


def require(condition, field):
    if not condition:
        raise Mismatch(field)


def https(value):
    uri = urlsplit(value)
    require(uri.scheme == "https" and uri.hostname and uri.port != 0 and
            not any(c in value for c in "@?#\\") and not any(c.isspace() for c in value), "HTTPS URL")
    return uri


def authority(uri):
    return uri.hostname, uri.port or 443


def check(data):
    for field, schema in (("product", "Product"), ("web", "Client"), ("mini", "Client"), ("discovery", "Discovery")):
        validator = Draft202012Validator(
            {"components": SPEC["components"], "$ref": "#/components/schemas/" + schema},
            format_checker=FormatChecker())
        require(validator.is_valid(data[field]), field + " OpenAPI")

    config, discovery = data["config"], data["discovery"]
    issuer, origin, internal = (config[k] for k in ("IAM_ISSUER", "BFF_ORIGIN", "IAM_MEMBERS_URL"))
    for url in (issuer, origin, internal):
        require(not https(url).path, "Origin")
    require(authority(https(internal)) != authority(https(issuer)), "IAM_MEMBERS_URL")
    require(config["BASE_PLATFORM_URL"] == discovery["issuer"] == issuer, "IAM_ISSUER")
    require(discovery["jwks_uri"] == config["IAM_JWKS_URL"] == issuer + "/.well-known/jwks.json", "JWKS")
    for name, route in (("authorization_endpoint", "/oauth2/authorize"), ("token_endpoint", "/oauth2/token")):
        require(discovery[name] == issuer + route, name)

    product, web, mini = data["product"], data["web"], data["mini"]
    code = product["product_code"]
    require(product["status"] == "ACTIVE" and config["IAM_PRODUCT_CODE"] == code, "IAM_PRODUCT_CODE")
    require(product["product_id"] == web["product_id"] == mini["product_id"], "product_id")
    require(web["client_type"] == "WEB" and web["client_id"] == config["BFF_CLIENT_ID"], "BFF_CLIENT_ID")
    require(mini["client_type"] == "WECHAT_MINI" and mini["client_id"] == config["IAM_MINI_CLIENT_ID"]
            and mini["client_id"] != web["client_id"], "IAM_MINI_CLIENT_ID")
    require(mini["wechat_app_id"] == config["wechat_app_id"], "wechat_app_id")
    require(origin + "/api/v1/bff/callback" in web["redirect_uris"], "redirect_uris")
    entry = data["iam"]["invitation"]["entries"][code]
    require(entry["client-id"] == web["client_id"], "invitation client-id")
    target = https(entry["url"])
    require(authority(target) == authority(https(origin))
            and not any(segment.lower().replace("%2e", ".") in (".", "..")
                        for segment in target.path.split("/")), "invitation URL")

    for callback in web["redirect_uris"]:
        uri = urlsplit(callback)
        if authority(uri) == authority(target) and not uri.query:
            require((uri.path or "/") != (target.path or "/"), "invitation URL")

    # 智能填报在路由启动前逐字比较 location.pathname 和构建时的 BASE_URL。
    entry_path = target.path or "/"
    require(entry_path == config.get("BASE_URL", "/") and entry_path.endswith("/"),
            "invitation URL / BASE_URL")

    require(config["redis_reader"] == code.lower() + "_auth_reader", "redis_reader")
    internal_config = data["iam"]["internal"]
    capacity = internal_config["verify"]["per-minute"]["store-copilot"]
    require(type(capacity) is int and 0 < capacity <= 2147483647, "store-copilot verify per-minute")
    services = internal_config["services"]
    require(bool(services), "services")
    fingerprints = set()
    for service in services:
        require(service["service-id"] == "store-copilot" and service["product-code"] == code, "service product")
        require(re.fullmatch("[0-9a-f]{64}", service["certificate-sha256"]), "certificate-sha256")
        require(service["certificate-sha256"] not in fingerprints, "duplicate certificate")
        fingerprints.add(service["certificate-sha256"])
        require(isinstance(service["sources"], list) and service["sources"], "sources")
        for source in service["sources"]:
            ipaddress.ip_network(source)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法 python3 check.py registration.json")
    try:
        check(json.loads(Path(sys.argv[1]).read_text()))
    except Mismatch as error:
        sys.exit("登记核对失败，检查 " + str(error))
    except (KeyError, TypeError, ValueError, OSError, AttributeError):
        sys.exit("登记核对失败，请检查文件、字段和格式。")
    print("登记摘录一致。未检查网络、证书实物、密钥、运行中配置或订阅。")
