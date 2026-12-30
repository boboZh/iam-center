"""M0-01：核对首轮设计与双仓消费边界，不执行迁移或业务联验。"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

if __package__:
    from . import test_store_copilot
else:
    import test_store_copilot


IAM = Path(__file__).resolve().parents[2]
STORE = IAM.parent / "store-copilot"
WX03 = "ae11d06e71f2733e8bb255699eba862f1fdc6ba2"
INTERNAL = "/internal/iam/v2/tenants/{tenant_id}"
ADMIN = "/api/v2/tenants/{tenant_id}"
FIRST_AC = (1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14)


def git(*args):
    return subprocess.check_output(["git", "-C", str(IAM), *args])


def design_root():
    # M0 的草案尚未入库。仅在工作树和 HEAD 均无该目录时读取主工作区的成套设计，
    # 不逐文件回填，避免掩盖本地草案缺页或已跟踪文件被删除。
    drafts = "docs/platform-v2"
    if (IAM / drafts).exists() or git("ls-tree", "HEAD", "--", drafts) or git("ls-files", "--", drafts):
        return IAM
    if (IAM / ".git").is_file():
        common = git("rev-parse", "--path-format=absolute", "--git-common-dir")
        return Path(common.decode().strip()).parent
    # 普通单仓克隆不携带外部草案，双仓联验仍须完整。
    if (IAM / ".git").is_dir() and not STORE.exists():
        raise unittest.SkipTest("IAM 单仓克隆未包含外部 V2 设计草案")
    return IAM


class DesignRootTests(unittest.TestCase):
    def test_only_standalone_clone_without_drafts_can_skip(self):
        with TemporaryDirectory() as directory:
            root = Path(directory) / "iam-center"
            (root / ".git").mkdir(parents=True)
            store = root.parent / "store-copilot"
            with (patch(__name__ + ".IAM", root), patch(__name__ + ".STORE", store),
                  patch(__name__ + ".git", return_value=b"") as query):
                with self.assertRaisesRegex(unittest.SkipTest, "单仓克隆"):
                    design_root()
                for head, index in ((b"tracked", b""), (b"", b"tracked")):
                    query.side_effect = [head, index]
                    self.assertEqual(design_root(), root)
                query.side_effect = None
                with patch(__name__ + ".STORE", root.parent):
                    self.assertEqual(design_root(), root)
                (root / "docs/platform-v2").mkdir(parents=True)
                self.assertEqual(design_root(), root)


def table_rows(text, key_pattern):
    for line in text.splitlines():
        if line.startswith("|"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if re.fullmatch(key_pattern, cells[0]):
                yield cells


def numbers(text, prefix):
    """展开表格中 R01–02、R06、R08 和 AC04–AC08 等标记。"""
    pattern = rf"{prefix}(\d+)(?:–(?:{prefix})?(\d+))?"
    return tuple(n for start, end in re.findall(pattern, text)
                 for n in range(int(start), int(end or start) + 1))


class FirstRound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = design_root()
        cls.docs = cls.root / "docs/platform-v2"
        cls.requirements = (cls.docs / "01-requirements.md").read_text()
        cls.contract = (cls.docs / "03-contract.md").read_text()
        cls.plan = (cls.docs / "04-delivery.md").read_text()
        cls.spec = yaml.safe_load((cls.docs / "openapi.yaml").read_text())
        cls.paths = cls.spec["paths"]
        cls.schemas = cls.spec["components"]["schemas"]

    def test_draft_4_inventory_excludes_onboarding(self):
        self.assertEqual(self.spec["info"]["version"], "3.0.0-draft.4")
        self.assertEqual(len(self.paths), 38)
        self.assertEqual(len(self.schemas), 51)
        operations = [op for methods in self.paths.values() for op in methods.values()]
        self.assertEqual(len(operations), 44)
        self.assertEqual(len({op["operationId"] for op in operations}), 44)
        self.assertEqual(Counter(op["tags"][0] for op in operations),
                         {"发布": 1, "管理会话": 3, "管理": 23, "核验": 12, "巡店": 5})
        for path in self.paths:
            self.assertNotRegex(path, r"/(?:join|applications|onboarding|scan|qr-code)")

        sql = (self.docs / "schema.sql").read_text()
        tables = re.findall(r'\bcreate\s+table\s+(?:if not exists\s+)?"?(\w+)', sql.lower())
        model = (self.docs / "02-database.md").read_text()
        documented = [name for row in table_rows(model, r"`iam_\w+`(?:、`iam_\w+`)*")
                      for name in re.findall(r"`(iam_\w+)`", row[0])]
        self.assertEqual(len(set(tables)), 17)
        self.assertCountEqual(tables, documented)
        self.assertTrue({"iam_join_code", "iam_join_application", "iam_delegated_permission"}.isdisjoint(tables))
        self.assertIn("org_authz_version iam_version", sql)
        self.assertIn("org_directory_version iam_version", sql)
        self.assertIn(INTERNAL + "/auth-state", self.paths)

    def test_requirements_by_acceptance_scenario(self):
        requirements = list(table_rows(self.requirements, r"R\d+"))
        self.assertCountEqual([row[0] for row in requirements], [f"R{i:02}" for i in range(1, 15)])
        self.assertEqual([key for key, title, _ in requirements if "M3 后置" in title], ["R09", "R10"])
        expected = {
            "AC01": (1, 2), "AC02": (3, 4), "AC03": (4, 5), "AC04": (6, 7),
            "AC05": (6, 7), "AC06": (6, 8), "AC07": (2, 8), "AC08": (7, 8, 14),
            "AC10": (11,), "AC11": (1, 12, 13), "AC12": (12, 13), "AC13": (13,), "AC14": (14,),
        }
        scenarios = list(table_rows(self.requirements, r"AC\d+"))
        self.assertCountEqual([row[0] for row in scenarios], [*expected, "AC09"])
        for ac, refs, result in scenarios:
            with self.subTest(ac=ac):
                self.assertTrue(result)
                if ac == "AC09":
                    self.assertEqual(refs, "R09–10（M3）")
                else:
                    self.assertEqual(numbers(refs, "R"), expected[ac])

    def test_card_coverage_by_round(self):
        first, later = self.plan.split("### 第二轮后置")
        first = first.split("### 第一轮交付")[1]
        later = later.split("## 2.")[0]
        expected = {
            "M0-01": (), "M0-02": (), "M1-01": (1,), "M1-02": (1, 11, 14), "M1-03": (1, 6),
            "M2-01": (2,), "M2-02": (3, 4), "M2-03": (7, 8, 12, 14),
            "M2-04": (4, 5, 10), "M2-05": (2, 3, 7),
            "M4-01": (5, 10, 11), "M4-02": (4, 5, 6, 7, 8, 10), "M4-03": (5, 6, 7, 12),
            "M4-04": (4, 10, 11, 12, 13), "M4-05": FIRST_AC,
        }
        cards = list(table_rows(first, r"M\d+-\d+"))
        self.assertCountEqual([row[0] for row in cards], expected.keys())
        for card, repo, dependencies, checks in cards:
            with self.subTest(card=card):
                self.assertNotIn("M3", dependencies)
                self.assertEqual(numbers(checks, "AC"), expected[card])
                if card == "M4-05":
                    self.assertIn("两仓联验", repo)
                    self.assertIn("手机号定向邀请 + V2 授权", checks)
        self.assertEqual([(card, dep, numbers(checks, "AC"))
                          for card, _, dep, checks in table_rows(later, r"M\d+-\d+")],
                         [("M3-01", "M4-05", (9,)), ("M3-02", "M3-01", (9,))])

    def test_confirmed_decisions_are_bound_to_their_own_entries(self):
        questions = (self.root / "docs/open-questions.md").read_text()
        expected = {
            "Q18": ("归 IAM", "必须重新登录", "未结工作随店走", "新环境初始化"),
            "Q19": ("authz_version", "/auth-state", "ASSIGN", "MANAGE", "ORG_SUBTREE",
                    "org_authz_version", "org_directory_version", "M3", "后置"),
            "Q20": ("必填 `candidate_scope`", "具体责任可用 `ALLOW_SELF`", "整体管理用 `EXCLUDE_SELF`"),
            "Q21": ("ORG_SUBTREE", "MANAGE", "仅督导有发起巡查权"),
            "Q22": ("角色优先（巡店沿用）", "单授权生效", "门店优先", "第一轮 M1/M2/M4"),
            "Q23": ("TENANT_ADMIN", "独占", "/members?role_id=", "member.read", "USE"),
            "Q24": ("scope_type = TENANT", "assignable_roles", "选中总部节点", "一律禁止", "配置阶段同步拦截"),
            "Q25": ("searchNodes", "getNodes", "必填、无默认值", "400 INVALID_REQUEST", "effective_status",
                    "`NEW` 仅返回 `ACTIVE`", "`OPEN` 返回 `ACTIVE` 与 `DISABLED`（不含 `ARCHIVED`）",
                    "`HISTORY` 返回 `ACTIVE`、`DISABLED` 与 `ARCHIVED`"),
        }
        entries = {}
        for section in questions.split("\n## ")[1:]:
            heading, _, body = section.partition("\n")
            for item in body.split("- **")[1:]:
                key = item.split()[0]
                if key in expected:
                    self.assertNotIn(key, entries)
                    self.assertIn("已确认", heading + item.split("**")[0])
                    entries[key] = item
        self.assertEqual(entries.keys(), expected.keys())
        for key, terms in expected.items():
            with self.subTest(decision=key):
                for term in terms:
                    self.assertIn(term, entries[key])

    def test_q20_q25_candidate_and_node_inputs(self):
        for endpoint, name in (("candidates", "CandidateQuery"), ("eligibility", "CandidateBatch")):
            op = self.paths[INTERNAL + "/" + endpoint]["post"]
            body = op["requestBody"]["content"]["application/json"]["schema"]
            self.assertEqual(body["$ref"], "#/components/schemas/" + name)
            schema = self.schemas[name]
            self.assertTrue({"purpose", "candidate_scope"} <= set(schema["required"]))
            scope = schema["properties"]["candidate_scope"]
            self.assertCountEqual(scope["enum"], ["ALLOW_SELF", "EXCLUDE_SELF"])
            self.assertNotIn("default", scope)
        search = self.paths[INTERNAL + "/nodes"]["post"]
        get = self.paths["/api/v2/me/nodes"]["get"]
        self.assertEqual((search["operationId"], get["operationId"]), ("searchNodes", "getNodes"))
        body = search["requestBody"]["content"]["application/json"]["schema"]
        self.assertIn("purpose", body["required"])
        purpose, = [p for p in get["parameters"] if p.get("name") == "purpose"]
        self.assertEqual(purpose["in"], "query")
        self.assertIs(purpose["required"], True)
        for field in (body["properties"]["purpose"], purpose["schema"]):
            self.assertNotIn("default", field)
            self.assertCountEqual(field["enum"], ["NEW", "OPEN", "HISTORY"])

    def test_q23_q24_delegation_boundaries(self):
        holders = self.paths[ADMIN + "/roles/{role_id}/holders"]["get"]
        self.assertIn("企业专用管理员", holders["summary"])
        members = self.paths[ADMIN + "/members"]["get"]
        self.assertTrue(any(p.get("name") == "role_id" and p["in"] == "query"
                            for p in members["parameters"]))
        self.assertRegex(self.contract, r"/holders` 由 `TENANT_ADMIN` 独占.*`USE`.*GET /members\?role_id=")
        self.assertRegex(self.contract, r"`member.read` \| 成员与授权 .*查看 `USE` .*按 `role_id` 筛选")
        self.assertEqual(set(self.schemas["Delegation"]["properties"]), {"assignable_roles"})
        self.assertRegex(self.contract, r"/delegation` .*非 `TENANT` 策略时，禁止在 `assignable_roles` 中配置 `TENANT`")
        self.assertRegex(self.contract, r"仅管理域策略为 `TENANT` .*按白名单分配 `TENANT` .*即使选总部节点.*禁止分配")

    def test_q18_q22_product_boundaries(self):
        decision = (self.root / "docs/iam-store-rbac/07-platform-v2-decisions.md").read_text()
        self.assertRegex(decision, r"角色优先.*巡店（沿用）.*先选角色再选视角.*只校验所选单条授权")
        self.assertIn("不隐式分配业务角色", self.requirements)
        self.assertIn("Q16、Q17 不纳入本轮功能验收", self.plan)

    @unittest.skipUnless(STORE.is_dir(), "需要相邻巡店仓库")
    def test_store_candidate_duties(self):
        store = self.root.parent / "store-copilot"
        guide = (store / "docs/iam-store-rbac/README.md").read_text()
        self.assertIn(self.spec["info"]["version"], guide)
        self.assertRegex(guide, r"执行总监与督导都按 `ORG_SUBTREE`.*自动跟随 `MANAGE`")
        duties = [(row[0].split("、")[0], row[1]) for row in table_rows(guide, r".+")
                  if row[1] in ("`ALLOW_SELF`", "`EXCLUDE_SELF`")]
        self.assertCountEqual(duties, [
            ("选择整改执行人", "`ALLOW_SELF`"), ("选择被评价人", "`ALLOW_SELF`"),
            ("指定交班接收人", "`ALLOW_SELF`"), ("具体任务的默认执行人", "`ALLOW_SELF`"),
            ("全店兜底管理", "`EXCLUDE_SELF`"),
        ])

    @unittest.skipUnless(STORE.is_dir(), "需要相邻巡店仓库")
    def test_q21_director_template_matches_store_matrix_and_catalog(self):
        matrix = (STORE / "docs/iam-store-rbac/03-permission-matrix.md").read_text()
        seeds = matrix.split("## 种子表")[1].split("## 不单列权限")[0]
        roles = ("PRODUCT_ADMIN", "PART_TIME", "STAFF", "MANAGER", "SUPERVISOR", "DIRECTOR")
        rows = list(table_rows(seeds, r"`[\w.]+`"))
        self.assertEqual(len(rows), 83)
        permissions = {row[0].strip("`"): [r for r, mark in zip(roles, row[6:12]) if mark == "✓"]
                       for row in rows}
        self.assertEqual(len(permissions), 83)
        self.assertEqual(sum(map(len, permissions.values())), 163)
        catalog = (STORE / "server/src/modules/permissions/catalog.ts").read_text()
        generated = re.findall(r"code: '([\w.]+)',.*?roles: (\[.*?\])", catalog, re.S)
        self.assertCountEqual([code for code, _ in generated], permissions.keys())
        self.assertEqual({code: yaml.safe_load(names) for code, names in generated}, permissions)
        self.assertEqual(permissions["inspection.create"], ["SUPERVISOR"])
        example = self.contract.split("<!-- schema: TemplateInput -->")[1].split("~~~json")[1].split("~~~")[0]
        director = json.loads(example)
        self.assertEqual((director["template_code"], director["scope_type"]), ("DIRECTOR", "ORG_SUBTREE"))
        self.assertEqual(len(director["permission_codes"]), 26)
        self.assertCountEqual(director["permission_codes"],
                              [code for code, assigned in permissions.items() if "DIRECTOR" in assigned])


@unittest.skipUnless(STORE.is_dir(), "需要相邻巡店仓库")
class StoreCompatibility(unittest.TestCase):
    def test_wx03_lock_against_paired_commit_only(self):
        readme = (STORE / "docs/contracts/README.md").read_text()
        pairing = readme.split("## WX-03 契约配对")[1].split("\n## ")[0]
        self.assertIn(f"IAM 2.1.0 提供方 `{WX03}`", pairing)
        lock = "docs/tests/fixtures/wechat-c07.sha256"
        original = git("show", f"{WX03}:{lock}")
        self.assertEqual((IAM / lock).read_bytes(), original)
        lines = original.decode().splitlines()
        self.assertEqual(len(lines), 5)
        for line in lines:
            digest, path = line.split()
            with self.subTest(path=path):
                self.assertEqual(sha256(git("show", f"{WX03}:{path}")).hexdigest(), digest)
                if path == "docs/openapi-v1.yaml":
                    self.assertIn(digest, pairing)

    def test_current_iam_and_store_subset_in_both_directions(self):
        consumer = yaml.safe_load((STORE / "docs/contracts/base-platform.yaml").read_text())
        provider = test_store_copilot.registration.SPEC
        self.assertEqual(consumer["info"]["version"], "2.1.0")
        self.assertEqual(len(consumer["paths"]), 17)
        self.assertEqual(sum(map(len, consumer["paths"].values())), 17)
        # 提供方沿 $ref 和 security 递归检查，反向逐项核对巡店随包带出的全部组件。
        test_store_copilot.Provider().assert_consumed_components(consumer, consumer["paths"])
        for group, items in consumer["components"].items():
            for name, value in items.items():
                with self.subTest(group=group, name=name):
                    self.assertEqual(value, provider["components"][group][name])


if __name__ == "__main__":
    unittest.main()
