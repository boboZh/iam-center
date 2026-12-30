"""M0 首轮设计回归。只读取文档、相邻巡店工作树和 WX-03 提供方历史。"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import unittest

import yaml


DOCS = Path(__file__).resolve().parents[1]
V2 = DOCS / "platform-v2"
STORE = DOCS.parents[1] / "store-copilot"
REQUIREMENTS = (V2 / "01-requirements.md").read_text()
CONTRACT = (V2 / "03-contract.md").read_text()
PLAN = (V2 / "04-delivery.md").read_text()
SPEC = yaml.safe_load((V2 / "openapi.yaml").read_text())
SCHEMAS = SPEC["components"]["schemas"]
INTERNAL = "/internal/iam/v2/tenants/{tenant_id}"
ADMIN = "/api/v2/tenants/{tenant_id}"
WX03 = "ae11d06e71f2733e8bb255699eba862f1fdc6ba2"


def rows(document, pattern):
    """按首列选取表格行，保留重复行以便发现编号重复。"""
    for line in document.splitlines():
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if re.fullmatch(pattern, cells[0]):
                yield cells


def body(path, verb="post"):
    return SPEC["paths"][path][verb]["requestBody"]["content"]["application/json"]["schema"]


class FirstRound(unittest.TestCase):
    def test_draft_inventory(self):
        self.assertEqual(SPEC["info"]["version"], "3.0.0-draft.4")
        self.assertEqual(len(SPEC["paths"]), 38)
        self.assertEqual(len(SCHEMAS), 51)
        operations = []
        for path, methods in SPEC["paths"].items():
            self.assertNotRegex(path.lower(), r"/(?:join|applications|scan|qr|onboarding)")
            operations.extend(methods.values())
        self.assertEqual(len(operations), 44)
        self.assertEqual(len({op["operationId"] for op in operations}), 44)
        self.assertEqual(Counter(op["tags"][0] for op in operations),
                         {"发布": 1, "管理会话": 3, "管理": 23, "核验": 12, "巡店": 5})

    def test_first_round_tables(self):
        model = (V2 / "02-database.md").read_text()
        documented = [name for group, _ in rows(model, r"`iam_\w+`(?:、`iam_\w+`)*")
                      for name in re.findall(r"`(iam_\w+)`", group)]
        sql = (V2 / "schema.sql").read_text()
        tables = re.findall(r'(?im)^\s*CREATE\s+TABLE\s+(?:IF NOT EXISTS\s+)?"?(\w+)', sql)
        self.assertEqual(len(tables), 17)
        self.assertEqual(len(set(tables)), 17)
        self.assertCountEqual(tables, documented)
        self.assertTrue({"iam_join_code", "iam_join_application", "iam_delegated_permission"}.isdisjoint(tables))

    def test_acceptance_to_requirements(self):
        requirements = list(rows(REQUIREMENTS, r"R\d+"))
        self.assertCountEqual([key for key, _, _ in requirements], [f"R{i:02}" for i in range(1, 15)])
        for key, title, behavior in requirements:
            self.assertTrue(title and behavior, key)
        self.assertEqual({key for key, title, _ in requirements if "M3 后置" in title}, {"R09", "R10"})
        scenarios = list(rows(REQUIREMENTS, r"AC\d+"))
        first = {
            "AC01": "R01–02", "AC02": "R03–04", "AC03": "R04–05", "AC04": "R06–07",
            "AC05": "R06–07", "AC06": "R06、R08", "AC07": "R02、R08", "AC08": "R07–08、R14",
            "AC10": "R11", "AC11": "R01、R12–13", "AC12": "R12–13", "AC13": "R13", "AC14": "R14",
        }
        self.assertCountEqual([key for key, _, _ in scenarios], [*first, "AC09"])
        for key, references, result in scenarios:
            with self.subTest(scenario=key):
                self.assertEqual(references, "R09–10（M3）" if key == "AC09" else first[key])
                self.assertTrue(result)

    def test_cards_by_round(self):
        # 只对照每卡交付列，避免末尾联验总表掩盖实现卡缺项。
        first, deferred = PLAN.split("### 第一轮交付")[1].split("## 2.")[0].split("### 第二轮后置")
        expected = {
            "M0-01": (), "M0-02": (),
            "M1-01": (1,), "M1-02": (1, 11, 14), "M1-03": (1, 6),
            "M2-01": (2,), "M2-02": (3, 4), "M2-03": (7, 8, 12, 14),
            "M2-04": (4, 5, 10), "M2-05": (2, 3, 7),
            "M4-01": (5, 10, 11), "M4-02": (4, 5, 6, 7, 8, 10),
            "M4-03": (5, 6, 7, 12), "M4-04": (4, 10, 11, 12, 13),
            "M4-05": (1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14),
        }
        for section, mapping in [(first, expected), (deferred, {"M3-01": (9,), "M3-02": (9,)})]:
            cards = list(rows(section, r"M\d+-\d+"))
            self.assertCountEqual([card[0] for card in cards], mapping.keys())
            for card, _, prerequisites, delivery in cards:
                with self.subTest(card=card):
                    if card in expected:
                        self.assertNotIn("M3", prerequisites)
                    else:
                        self.assertEqual(prerequisites, "M4-05" if card == "M3-01" else "M3-01")
                    refs = re.findall(r"AC(\d+)(?:–AC(\d+))?", delivery)
                    actual = [i for start, end in refs for i in range(int(start), int(end or start) + 1)]
                    self.assertCountEqual(actual, mapping[card])


class Decisions(unittest.TestCase):
    def test_confirmed_decisions(self):
        questions = (DOCS / "open-questions.md").read_text()
        rules = {
            "Q18": ("按需取权", "必须重新登录", "未结工作随店走", "新环境初始化"),
            "Q19": ("authz_version", "/auth-state", "ASSIGN", "MANAGE", "ORG_SUBTREE",
                    "org_directory_version", "M3 扫码入企后置"),
            "Q20": ("必填 `candidate_scope`", "具体责任可用 `ALLOW_SELF`", "整体管理用 `EXCLUDE_SELF`"),
            "Q21": ("ORG_SUBTREE", "MANAGE", "无管辖时门店范围为空", "仅督导有发起巡查权"),
            "Q22": ("角色优先（巡店沿用）", "单授权生效", "区域只读预览", "待记账接入前"),
            "Q23": ("`TENANT_ADMIN` 独占", "/members?role_id=", "member.read", "按 `USE` 范围裁剪"),
            "Q24": ("scope_type = TENANT", "assignable_roles", "总部节点", "一律禁止", "配置阶段同步拦截"),
            "Q25": ("searchNodes", "getNodes", "必填、无默认值", "400 INVALID_REQUEST", "effective_status"),
        }
        for key, phrases in rules.items():
            with self.subTest(decision=key):
                blocks = list(re.finditer(rf"^- \*\*{key}\b.*?(?=^## |^- \*\*|\Z)", questions, re.M | re.S))
                self.assertEqual(len(blocks), 1)
                block = blocks[0].group()
                heading = questions[:blocks[0].start()].rsplit("## ", 1)[-1].splitlines()[0]
                self.assertIn("已确认", heading + block.split("**", 2)[1])
                for phrase in phrases:
                    self.assertIn(phrase, block)

    def test_q18_q19_q22_role_first(self):
        design = (DOCS / "iam-store-rbac/07-platform-v2-decisions.md").read_text()
        self.assertIn("一次操作只校验所选单条授权", design)
        self.assertIn("排班和记账接入另排", PLAN)
        self.assertIn("不隐式分配业务角色", REQUIREMENTS)
        self.assertIn("暂不落表、不设默认值、不接入准入逻辑", REQUIREMENTS)
        self.assertIn("Q16、Q17 不纳入本轮功能验收", PLAN)
        self.assertEqual(set(SCHEMAS["Binding"]["required"]), {"role_id", "grant_id"})
        self.assertTrue({"stores", "store_ids", "permission_codes", "grants"}.isdisjoint(
            SCHEMAS["Profile"]["properties"]))
        snapshot = SPEC["paths"][INTERNAL + "/auth-state"]["post"]["responses"]["200"]
        self.assertEqual(snapshot["content"]["application/json"]["schema"]["$ref"],
                         "#/components/schemas/AuthStateSnapshot")
        self.assertLessEqual({"authz_version", "session_authz_version", "org_authz_version", "org_directory_version"},
                             set(SCHEMAS["AuthStateSnapshot"]["required"]))

    def test_q20_candidate_selection_and_recheck(self):
        for suffix, name in [("/candidates", "CandidateQuery"), ("/eligibility", "CandidateBatch")]:
            with self.subTest(endpoint=suffix):
                self.assertEqual(body(INTERNAL + suffix)["$ref"], "#/components/schemas/" + name)
                schema = SCHEMAS[name]
                self.assertLessEqual({"purpose", "candidate_scope", "required_operations", "store_ids"},
                                     set(schema["required"]))
                scope = schema["properties"]["candidate_scope"]
                self.assertCountEqual(scope["enum"], ["ALLOW_SELF", "EXCLUDE_SELF"])
                self.assertNotIn("default", scope)

    def test_q23_q24_holders_and_delegation(self):
        holders = SPEC["paths"][ADMIN + "/roles/{role_id}/holders"]["get"]
        self.assertIn("企业专用管理员", holders["summary"])
        members = SPEC["paths"][ADMIN + "/members"]["get"]
        self.assertIn(("role_id", "query"), [(p.get("name"), p.get("in")) for p in members["parameters"]])
        self.assertIn("`GET /roles/{id}/holders` 由 `TENANT_ADMIN` 独占", CONTRACT)
        self.assertIn("受托人自动按 `USE` 范围裁剪", CONTRACT)
        for code, _, _, description in rows(CONTRACT, r"`(?:role|member)\.read`"):
            self.assertNotRegex(description, r"holders|持有人", code)
        self.assertIn("仅管理域策略为 `TENANT` 的全企业受托人可按白名单分配 `TENANT` 策略业务角色", CONTRACT)
        self.assertIn("禁止在 `assignable_roles` 中配置 `TENANT` 策略目标角色", CONTRACT)
        self.assertIn("即使选总部节点）禁止分配 `TENANT` 策略角色", CONTRACT)
        self.assertEqual(body(ADMIN + "/roles/{role_id}/delegation", "put")["$ref"], "#/components/schemas/Delegation")
        self.assertEqual(set(SCHEMAS["Delegation"]["properties"]), {"assignable_roles"})

    def test_q25_node_purpose(self):
        search = body(INTERNAL + "/nodes")
        self.assertIn("purpose", search["required"])
        params = SPEC["paths"]["/api/v2/me/nodes"]["get"]["parameters"]
        query, = [p for p in params if p.get("name") == "purpose" and p["in"] == "query"]
        self.assertIs(query["required"], True)
        for purpose in [search["properties"]["purpose"], query["schema"]]:
            self.assertNotIn("default", purpose)
            self.assertCountEqual(purpose["enum"], ["NEW", "OPEN", "HISTORY"])
        self.assertIn("effective_status", SCHEMAS["Node"]["required"])
        self.assertIn("`NEW` 仅 `ACTIVE`、`OPEN` 含 `ACTIVE`/`DISABLED`（不含 `ARCHIVED`）、"
                      "`HISTORY` 含 `ACTIVE`/`DISABLED`/`ARCHIVED`", REQUIREMENTS)
        self.assertEqual(body("/api/v2/me/actions")["properties"]["purpose"]["default"], "OPEN")


def wx03_blob(path):
    return subprocess.check_output(["git", "show", f"{WX03}:{path}"], cwd=DOCS.parent)


class HistoricalLock(unittest.TestCase):
    def test_wx03_provider_fingerprints(self):
        # 后续产品管理修订已改变当前文件，只对指定提交中的原始字节核对摘要。
        path = "docs/tests/fixtures/wechat-c07.sha256"
        manifest = wx03_blob(path)
        self.assertEqual((DOCS.parent / path).read_bytes(), manifest)
        entries = [line.split() for line in manifest.decode().splitlines()]
        self.assertEqual(len(entries), 5)
        for digest, name in entries:
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256(wx03_blob(name)).hexdigest(), digest)


def referenced_components(provider, paths):
    """从消费路径出发，递归收集 $ref 和按名称引用的认证方案。"""
    result = {}

    def include(group, name):
        entries = result.setdefault(group, {})
        if name not in entries:
            entries[name] = provider["components"][group][name]
            visit(entries[name])

    def visit(value):
        if isinstance(value, dict):
            if "$ref" in value:
                group, name = value["$ref"].removeprefix("#/components/").split("/")
                include(group, name)
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(paths)
    for methods in paths.values():
        for operation in methods.values():
            for requirement in operation["security"]:
                for scheme in requirement:
                    include("securitySchemes", scheme)
    return result


@unittest.skipUnless(STORE.is_dir(), "需要相邻 store-copilot 工作树")
class StoreAlignment(unittest.TestCase):
    def test_current_wx03_consumption(self):
        contracts = STORE / "docs/contracts"
        self.assertIn(WX03, (contracts / "README.md").read_text())
        locks = (contracts / "SHA256SUMS").read_text().splitlines()
        raw = (contracts / "base-platform.yaml").read_bytes()
        self.assertIn(f"{hashlib.sha256(raw).hexdigest()}  docs/contracts/base-platform.yaml", locks)
        provider = yaml.safe_load((DOCS / "openapi-v1.yaml").read_text())
        consumer = yaml.safe_load(raw)
        for spec in (provider, consumer):
            self.assertEqual(spec["info"]["version"], "2.1.0")
        self.assertEqual(len(consumer["paths"]), 17)
        self.assertCountEqual(
            [op["operationId"] for methods in consumer["paths"].values() for op in methods.values()],
            "readDiscovery readJWKS authorize exchange wechatLogin wechatBind refreshMini switchTenant "
            "logout me authState searchMembers batchMembers membershipInvitationGrant verifyMemberships "
            "wechatAccessToken resolveWechatRecipients".split(),
        )
        paths = {path: provider["paths"][path] for path in consumer["paths"]}
        for path, methods in paths.items():
            self.assertEqual(consumer["paths"][path], methods, path)
        expected = referenced_components(provider, paths)
        self.assertEqual(consumer["components"].keys(), expected.keys())
        for group, entries in expected.items():
            actual = consumer["components"][group]
            self.assertEqual(actual.keys(), entries.keys(), group)
            for name, definition in entries.items():
                self.assertEqual(actual[name], definition, f"{group}/{name}")

    def test_q20_store_candidate_policies(self):
        guide = (STORE / "docs/iam-store-rbac/README.md").read_text()
        policies = [(scene, policy) for scene, policy, _ in rows(guide, r"选择.*|指定交班.*|具体任务.*|全店.*")]
        self.assertEqual(policies, [
            ("选择整改执行人、单条转派给新执行人", "`ALLOW_SELF`"),
            ("选择被评价人", "`ALLOW_SELF`"),
            ("指定交班接收人", "`ALLOW_SELF`"),
            ("具体任务的默认执行人、指定复核人或批量接任人", "`ALLOW_SELF`"),
            ("全店兜底管理、整区代理或须代管他人数据的职责", "`EXCLUDE_SELF`"),
        ])
        self.assertIn("用 `/eligibility` 复验目标任职", guide)

    def test_q21_director_and_supervisor(self):
        matrix = (STORE / "docs/iam-store-rbac/03-permission-matrix.md").read_text()
        seed = matrix.split("## 种子表")[1].split("## 不单列权限")[0]
        columns = ("PRODUCT_ADMIN", "PART_TIME", "STAFF", "MANAGER", "SUPERVISOR", "DIRECTOR")
        permissions = {}
        for row in rows(seed, r"`[a-z_.]+`"):
            self.assertNotIn(row[0].strip("`"), permissions)
            permissions[row[0].strip("`")] = [role for role, mark in zip(columns, row[6:12]) if mark == "✓"]
        self.assertEqual(len(permissions), 83)
        self.assertEqual(sum(map(len, permissions.values())), 163)
        catalog = (STORE / "server/src/modules/permissions/catalog.ts").read_text()
        entries = re.findall(r"code: '([^']+)',[^{}]*?roles: \[([^\]]*)\]", catalog)
        self.assertCountEqual([code for code, _ in entries], permissions.keys())
        for code, roles in entries:
            self.assertCountEqual(re.findall(r"'(\w+)'", roles), permissions[code], code)
        self.assertEqual(permissions["inspection.create"], ["SUPERVISOR"])
        director = [code for code, roles in permissions.items() if "DIRECTOR" in roles]
        template = json.loads(CONTRACT.split("<!-- schema: TemplateInput -->\n~~~json\n")[1].split("~~~")[0])
        self.assertEqual(template["scope_type"], "ORG_SUBTREE")
        self.assertEqual(len(director), 26)
        self.assertCountEqual(template["permission_codes"], director)
        self.assertEqual([(name, scope, count) for name, scope, count, _ in rows(REQUIREMENTS, "执行总监|督导")],
                         [("督导", "`ORG_SUBTREE`", "41"), ("执行总监", "`ORG_SUBTREE`", "26")])


if __name__ == "__main__":
    unittest.main()
