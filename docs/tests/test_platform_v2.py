"""公共底座 V2 首轮设计回归。IAM 须包含 WX-03 发布历史。

单仓 discover 仅运行本地检查。双仓并排时自动联验，直接运行本文件强制联验。
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import unittest

import yaml


IAM = Path(__file__).resolve().parents[2]
DOCS = IAM / "docs"
V2 = DOCS / "platform-v2"
STORE = IAM.parent / "store-copilot" / "docs"
WX03 = "ae11d06e71f2733e8bb255699eba862f1fdc6ba2"
INTERNAL = "/internal/iam/v2/tenants/{tenant_id}"
FIRST_AC = set(range(1, 15)) - {9}
FIRST_REQUIREMENTS = set(range(1, 15)) - {9, 10}


def rows(text, pattern):
    """只取以编号开头的表格行，保留重复行供断言检查。"""
    for line in text.splitlines():
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if re.fullmatch(pattern, cells[0]):
                yield cells


def numbers(text, prefix):
    """需求写作 R01–02，交付卡写作 AC01–AC08。"""
    result = []
    for start, end in re.findall(rf"{prefix}(\d+)(?:–(?:{prefix})?(\d+))?", text):
        result.extend(range(int(start), int(end or start) + 1))
    return result


class DeliveryPlan(unittest.TestCase):
    def test_requirements_by_scenario(self):
        doc = (V2 / "01-requirements.md").read_text()
        requirements = list(rows(doc, r"R\d+"))
        scenarios = list(rows(doc, r"AC\d+"))
        self.assertCountEqual([r[0] for r in requirements], [f"R{i:02}" for i in range(1, 15)])
        self.assertCountEqual([s[0] for s in scenarios], [f"AC{i:02}" for i in range(1, 15)])
        self.assertEqual({key for key, title, _ in requirements if "M3 后置" in title}, {"R09", "R10"})
        self.assertEqual({key for key, refs, _ in scenarios if "M3" in refs}, {"AC09"})

        expected = {
            1: [1, 2], 2: [3, 4], 3: [4, 5], 4: [6, 7], 5: [6, 7],
            6: [6, 8], 7: [2, 8], 8: [7, 8, 14], 10: [11],
            11: [1, 12, 13], 12: [12, 13], 13: [13], 14: [14],
        }
        actual = {int(key[2:]): numbers(refs, "R") for key, refs, _ in scenarios}
        self.assertEqual(actual.pop(9), [9, 10])
        self.assertEqual(actual, expected)
        self.assertEqual(set(actual), FIRST_AC)
        self.assertEqual(set().union(*actual.values()), FIRST_REQUIREMENTS)

    def test_cards_by_round(self):
        plan = (V2 / "04-delivery.md").read_text()
        first, deferred = plan.split("### 第一轮交付")[1].split("### 第二轮后置")
        deferred = deferred.split("\n## 2.")[0]
        expected = {
            "M0-01": [], "M0-02": [],
            "M1-01": [1], "M1-02": [1, 11, 14], "M1-03": [1, 6],
            "M2-01": [2], "M2-02": [3, 4], "M2-03": [7, 8, 12, 14],
            "M2-04": [4, 5, 10], "M2-05": [2, 3, 7],
            "M4-01": [5, 10, 11], "M4-02": [4, 5, 6, 7, 8, 10],
            "M4-03": [5, 6, 7, 12], "M4-04": [4, 10, 11, 12, 13],
            "M4-05": sorted(FIRST_AC),
        }
        cards = list(rows(first, r"M\d+-\d+"))
        self.assertCountEqual([row[0] for row in cards], expected.keys())
        for card, _, dependencies, outcome in cards:
            with self.subTest(card=card):
                self.assertNotIn("M3", dependencies)
                self.assertEqual(numbers(outcome, "AC"), expected[card])
        self.assertEqual(
            [(card, deps, numbers(outcome, "AC"))
             for card, _, deps, outcome in rows(deferred, r"M\d+-\d+")],
            [("M3-01", "M4-05", [9]), ("M3-02", "M3-01", [9])],
        )


class FirstRoundDesign(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = yaml.safe_load((V2 / "openapi.yaml").read_text())
        cls.paths = cls.spec["paths"]
        cls.schemas = cls.spec["components"]["schemas"]

    def test_draft_inventory_excludes_m3(self):
        self.assertEqual(self.spec["info"]["version"], "3.0.0-draft.4")
        self.assertEqual(len(self.paths), 38)
        operations = [op for methods in self.paths.values() for op in methods.values()]
        self.assertEqual(len(operations), 44)
        self.assertEqual(len({op["operationId"] for op in operations}), 44)
        self.assertEqual(Counter(op["tags"][0] for op in operations),
                         {"发布": 1, "管理会话": 3, "管理": 23, "核验": 12, "巡店": 5})
        self.assertEqual(len(self.schemas), 51)
        for path in self.paths:
            self.assertNotRegex(path.lower(), r"join|application|onboarding|qr[-_]?code|scan")

        ddl = (V2 / "schema.sql").read_text()
        model = (V2 / "02-database.md").read_text()
        tables = re.findall(r'(?im)^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?"?(\w+)', ddl)
        groups = rows(model, r"`iam_\w+`(?:、`iam_\w+`)*")
        documented = [name for group, _ in groups for name in re.findall(r"`(iam_\w+)`", group)]
        self.assertEqual(len(tables), 17)
        self.assertEqual(len(set(tables)), 17)
        self.assertCountEqual(tables, documented)
        self.assertFalse({"iam_join_code", "iam_join_application", "iam_delegated_permission"} & set(tables))

    def test_confirmed_decisions(self):
        # 按问题截取正文，防止相邻决策或后置备忘中的关键词掩盖缺失。
        questions = (DOCS / "open-questions.md").read_text()
        anchors = {
            "Q18": ("受影响员工必须重新登录", "未结工作随店走", "新环境初始化"),
            "Q19": ("authz_version", "/auth-state", "ASSIGN", "ORG_SUBTREE",
                    "org_authz_version", "org_directory_version", "M3 扫码入企后置"),
            "Q20": ("必填 `candidate_scope`", "具体责任可用 `ALLOW_SELF`", "整体管理用 `EXCLUDE_SELF`"),
            "Q21": ("ORG_SUBTREE", "MANAGE", "仅督导有发起巡查权"),
            "Q22": ("角色优先（巡店沿用）", "单授权生效", "记账接入前再补充契约"),
            "Q23": ("`TENANT_ADMIN`）独占", "/members?role_id=", "member.read", "按 `USE` 范围裁剪"),
            "Q24": ("scope_type = TENANT", "assignable_roles", "选中总部节点）一律禁止", "配置阶段同步拦截"),
            "Q25": ("searchNodes", "getNodes", "必填、无默认值", "400 INVALID_REQUEST", "effective_status"),
        }
        for key, terms in anchors.items():
            with self.subTest(question=key):
                matches = list(re.finditer(rf"^- \*\*{key}\b.*?(?=^[-#]|\Z)", questions, re.M | re.S))
                self.assertEqual(len(matches), 1)
                entry = matches[0].group()
                heading = questions[:matches[0].start()].rsplit("\n## ", 1)[-1].splitlines()[0]
                self.assertIn("已确认", heading + entry.split("**")[1])
                for term in terms:
                    self.assertIn(term, entry)

    def test_store_first_round_boundaries(self):
        decisions = (DOCS / "iam-store-rbac/07-platform-v2-decisions.md").read_text()
        requirements = (V2 / "01-requirements.md").read_text()
        self.assertIn("受影响员工必须重新登录", decisions)
        self.assertIn("未结工作随店走", decisions)
        self.assertIn("巡店（沿用） | 先选角色再选视角", decisions)
        self.assertIn("一次操作只校验所选单条授权", decisions)
        self.assertIn("第一轮沿用定向邀请 + V2 授权", decisions)
        self.assertIn("不隐式分配业务角色", requirements)
        self.assertIn("同一授权覆盖操作和所有目标", requirements)
        self.assertIn("AC09 随 M3 单独验收", requirements)

    def test_node_purpose_on_both_services(self):
        body = self.paths[INTERNAL + "/nodes"]["post"]["requestBody"]
        request = body["content"]["application/json"]["schema"]
        self.assertTrue(body["required"])
        self.assertIn("purpose", request["required"])
        params = self.paths["/api/v2/me/nodes"]["get"]["parameters"]
        query, = [p for p in params if p.get("name") == "purpose"]
        self.assertEqual(query["in"], "query")
        self.assertTrue(query["required"])
        for schema in (request["properties"]["purpose"], query["schema"]):
            self.assertNotIn("default", schema)
            self.assertCountEqual(schema["enum"], ["NEW", "OPEN", "HISTORY"])

    def test_delegation_and_holders(self):
        tenant = "/api/v2/tenants/{tenant_id}"
        holders = self.paths[tenant + "/roles/{role_id}/holders"]["get"]
        self.assertIn("企业专用管理员", holders["summary"])
        params = self.paths[tenant + "/members"]["get"]["parameters"]
        self.assertIn(("role_id", "query"), [(p.get("name"), p.get("in")) for p in params])
        self.assertEqual(set(self.schemas["Delegation"]["properties"]), {"assignable_roles"})
        contract = (V2 / "03-contract.md").read_text()
        self.assertIn("GET /roles/{id}/holders` 由 `TENANT_ADMIN` 独占", contract)
        self.assertIn("自身 `USE` 范围内成员统一走 `GET /members?role_id=...`", contract)
        self.assertIn("禁止在 `assignable_roles` 中配置 `TENANT` 策略目标角色", contract)
        self.assertIn("即使选总部节点）禁止分配 `TENANT` 策略角色", contract)

    def test_candidate_scopes(self):
        for route, name in [("candidates", "CandidateQuery"), ("eligibility", "CandidateBatch")]:
            body = self.paths[INTERNAL + "/" + route]["post"]["requestBody"]
            self.assertEqual(body["content"]["application/json"]["schema"]["$ref"],
                             "#/components/schemas/" + name)
            self.assertIn("candidate_scope", self.schemas[name]["required"])
            scope = self.schemas[name]["properties"]["candidate_scope"]
            self.assertNotIn("default", scope)
            self.assertCountEqual(scope["enum"], ["ALLOW_SELF", "EXCLUDE_SELF"])

    def test_director_template(self):
        template = director_template()
        self.assertEqual(template["scope_type"], "ORG_SUBTREE")
        self.assertEqual(len(template["permission_codes"]), 26)
        self.assertNotIn("inspection.create", template["permission_codes"])


def director_template():
    contract = (V2 / "03-contract.md").read_text()
    example = contract.split("<!-- schema: TemplateInput -->\n~~~json\n")[1].split("~~~")[0]
    return json.loads(example)


def referenced_components(spec, paths):
    """沿提供方的引用闭包构造消费子集。security 使用名称，不经过 $ref。"""
    components = {}

    def include(group, name):
        entries = components.setdefault(group, {})
        if name not in entries:
            entries[name] = spec["components"][group][name]
            visit(entries[name])

    def visit(value):
        if isinstance(value, dict):
            if "$ref" in value:
                ref = value["$ref"]
                if not ref.startswith("#/components/"):
                    raise ValueError(ref)
                include(*ref.split("/")[2:])
            for requirement in value.get("security", []):
                for name in requirement:
                    include("securitySchemes", name)
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(paths)
    return components


class HistoricalLock(unittest.TestCase):
    def test_wx03_historical_lock(self):
        def historical(path):
            return subprocess.check_output(["git", "show", f"{WX03}:{path}"], cwd=IAM)

        lock = "docs/tests/fixtures/wechat-c07.sha256"
        original = historical(lock)
        self.assertEqual((IAM / lock).read_bytes(), original)
        entries = original.decode().splitlines()
        self.assertEqual(len(entries), 5)
        for line in entries:
            digest, path = line.split()
            with self.subTest(path=path):
                self.assertEqual(sha256(historical(path)).hexdigest(), digest)


class StoreCompatibility(unittest.TestCase):
    def setUp(self):
        # 仅允许单仓发现模式缺少整个巡店仓库。已检出但缺文件时仍须报错。
        if __name__ != "__main__":
            try:
                STORE.parent.lstat()
            except FileNotFoundError:
                self.skipTest("需要相邻的 store-copilot 仓库")

    def test_store_decisions(self):
        store = (STORE / "open-questions.md").read_text()
        self.assertIn("受影响员工必须重新登录", store)
        self.assertIn("未结工作随店走", store)

    def test_wx03_pairing(self):
        self.assertIn(WX03, (STORE / "contracts/README.md").read_text())

    def test_candidate_scopes_match_store_scenarios(self):
        store = (STORE / "iam-store-rbac/README.md").read_text()
        self.assertIn("3.0.0-draft.4", store)
        self.assertRegex(store, r"单条转派给新执行人 \| `ALLOW_SELF`")
        self.assertRegex(store, r"全店兜底管理[^|]+\| `EXCLUDE_SELF`")

    def test_director_template_matches_store_matrix_and_catalog(self):
        matrix = (STORE / "iam-store-rbac/03-permission-matrix.md").read_text()
        catalog = (STORE.parent / "server/src/modules/permissions/catalog.ts").read_text()
        # 文末还保留了 WX-03 取消的历史资格，不能计入现行目录。
        seed = matrix.split("## 种子表")[1].split("## 不单列权限的入口")[0]
        permissions = list(rows(seed, r"`[a-z_]+(?:\.[a-z_]+)+`"))
        generated = re.findall(r"code: '([^']+)',[^{}]*?roles: \[([^\]]*)\]", catalog)
        self.assertEqual(len(permissions), 83)
        columns = ("PRODUCT_ADMIN", "PART_TIME", "STAFF", "MANAGER", "SUPERVISOR", "DIRECTOR")
        expected = {row[0].strip("`"): [role for role, mark in zip(columns, row[6:12]) if mark == "✓"]
                    for row in permissions}
        self.assertEqual(len(expected), 83)
        self.assertEqual(sum(map(len, expected.values())), 163)
        self.assertCountEqual(expected.keys(), [code for code, _ in generated])
        for code, roles in generated:
            with self.subTest(permission=code):
                self.assertCountEqual(re.findall(r"'(\w+)'", roles), expected[code])
        director = [code for code, roles in expected.items() if "DIRECTOR" in roles]
        self.assertEqual(len(director), 26)
        self.assertCountEqual(director_template()["permission_codes"], director)
        create, = [row for row in permissions if row[0] == "`inspection.create`"]
        self.assertEqual(create[6:12], ["—", "—", "—", "—", "✓", "—"])
        self.assertEqual(dict(generated)["inspection.create"], "'SUPERVISOR'")

    def test_store_release_matches_publisher_and_template_assignments(self):
        from jsonschema import Draft202012Validator
        release = json.loads((STORE.parent / "server/prisma/platform-v2-catalog.json").read_bytes())
        spec = yaml.safe_load((V2 / "openapi.yaml").read_text())
        Draft202012Validator({"components": spec["components"], "$ref": "#/components/schemas/Release"}).validate(release)
        permissions = {p["permission_code"]: p for p in release["permissions"]}
        self.assertEqual(len(permissions), 60)
        self.assertFalse(any(p["scope_kind"] == "DELEGATED" for p in permissions.values()))
        templates = {t["template_code"]: t for t in release["templates"]}
        self.assertEqual(len(templates), 6)
        matrix = (STORE / "iam-store-rbac/03-permission-matrix.md").read_text()
        seed = matrix.split("## 种子表")[1].split("## 不单列权限的入口")[0]
        source = {row[0].strip("`"): row[6:12] for row in rows(seed, r"`[a-z_]+(?:\.[a-z_]+)+`")}
        moved = {code for code in source if code.startswith(("region.", "role.", "grant.", "member.", "delegation."))
                 or code.startswith("store.") and not code.startswith("store.default.")}
        self.assertEqual(len(moved), 23)
        self.assertEqual(permissions.keys(), source.keys() - moved)
        for index, (code, scope, size) in enumerate([
                ("HQ_OPERATIONS", "TENANT", 15), ("PART_TIME", "OWN_STORES", 17),
                ("STAFF", "OWN_STORES", 17), ("MANAGER", "OWN_STORES", 24),
                ("SUPERVISOR", "ORG_SUBTREE", 41), ("DIRECTOR", "ORG_SUBTREE", 26)]):
            template = templates[code]
            self.assertEqual(template["scope_type"], scope)
            self.assertEqual(len(template["permission_codes"]), size)
            self.assertCountEqual(template["permission_codes"],
                                  [p for p in permissions if source[p][index] == "✓"])
        self.assertEqual(templates["HQ_OPERATIONS"]["name"], "总部运营")
        self.assertCountEqual(templates["DIRECTOR"]["permission_codes"], director_template()["permission_codes"])

    def test_current_consumer_is_exact_subset(self):
        provider = yaml.safe_load((DOCS / "openapi-v1.yaml").read_text())
        consumer = yaml.safe_load((STORE / "contracts/base-platform.yaml").read_text())
        for spec in (provider, consumer):
            self.assertEqual(spec["info"]["version"], "2.1.0")
        ids = {
            "readDiscovery", "readJWKS", "authorize", "exchange", "wechatLogin", "wechatBind",
            "refreshMini", "switchTenant", "logout", "me", "authState", "searchMembers",
            "batchMembers", "membershipInvitationGrant", "verifyMemberships", "wechatAccessToken",
            "resolveWechatRecipients",
        }
        paths = {path: methods for path, methods in provider["paths"].items()
                 if any(op.get("operationId") in ids for op in methods.values() if isinstance(op, dict))}
        self.assertEqual(len(paths), 17)
        self.assertCountEqual([op["operationId"] for methods in paths.values() for op in methods.values()], ids)
        self.assertEqual(consumer["paths"].keys(), paths.keys())
        for path, item in paths.items():
            with self.subTest(path=path):
                self.assertEqual(consumer["paths"][path], item)
        expected = referenced_components(provider, paths)
        actual = consumer["components"]
        self.assertEqual(actual.keys(), expected.keys())
        for group, entries in expected.items():
            self.assertEqual(actual[group].keys(), entries.keys(), group)
            for name, component in entries.items():
                with self.subTest(group=group, name=name):
                    self.assertEqual(actual[group][name], component)


if __name__ == "__main__":
    unittest.main()
