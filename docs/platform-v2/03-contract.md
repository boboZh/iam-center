# 公共底座 V2 · 接口契约

[需求](01-requirements.md) · [数据库](02-database.md) · [OpenAPI 3.1](openapi.yaml) · [开发计划](04-delivery.md)

本文说明行为、调用顺序和错误处理。请求字段、必填项、读写头和类型以同目录 OpenAPI 为准。该文件为第一轮（M1/M2/M4）的多服务**增量设计稿**，`3.0.0-draft.4` 用于区分现行 [IAM 2.1.0](../openapi-v1.yaml) 和[巡店消费子集](../../../store-copilot/docs/contracts/base-platform.yaml)。**M3 扫码入企与审核相关路由（8 条路径、10 个操作）暂缓后置**，待 M4 切换稳定后再纳入契约。正式发布时按服务拆分并验证消费子集。

## 1. 调用边界与共用规则

| 调用方 | 路径前缀 | 必须验证 |
|---|---|---|
| 产品发布流水线 | `/internal/publisher/v2/products/{product_id}` | 仅发布证书及对应产品，禁止业务运行身份调用。IAM 自有管理权限随部署初始化。 |
| IAM 管理工作区 | `/api/v2/workspace`、`/api/v2/tenants/{tenant_id}` | 专用管理员经既有管理 BFF（密码登录），受委派个人经 Portal 认证（`iam_sso_session`）建立同源服务端工作区会话（`__Host-iam-workspace`）。路径租户必须等于当前企业。 |
| 产品服务端 | `/internal/iam/v2/tenants/{tenant_id}` | mTLS 证书映射服务、产品和操作白名单；逐次核租户、产品、时间窗。用户请求另核会话归属。内网请求不携带用户 Bearer，不得透出公网。 |
| 巡店 Web／小程序 | `/api/v2/me` | 业务网关按 Cookie 或 V2 业务 Bearer（含 `authz_version` 声明）取身份。Cookie 写入核 Origin 与 CSRF，保留原租户、账号和会话防串用检查。 |

- JSON 对象封闭，拒绝重复键、未声明字段、重复 ID、纯空白文本和同一业务键冲突的集合元素。ID 为小写 UUID，时间点为 UTC Unix 秒，开业日期为 `YYYY-MM-DD` 自然日。IAM 版本为正安全整数，会话上下文版本为十进制字符串。列表默认 30、最多 100（`/directory` 同步最多 500），批量最多 200，单次取权最多 32 个操作。
- 列表返回 `items` 和可选 `next_cursor`。按业务排序键加 ID 稳定排序。游标绑定身份、租户、域、过滤条件、角色、节点、版本和截止时间。树不带 `parent_id` 时从可见根开始；无权查看的祖先不返回兄弟信息。全树搜索只返回有权结果。
- 管理工作区：`GET /workspace/choices` 列出本人可选企业与受委派角色；`GET /workspace` 读取当前选中上下文与可用管理菜单动作（供浏览器刷新恢复）；`PUT /workspace` 切换企业及管理角色（专用管理员省略 `role_id`）并递增 `context_version`。管理请求须带 `X-Context-Version`。
- **并发与幂等分层**：
  - 单对象更新与撤销（`PATCH /nodes/{id}`、`PATCH /roles/{id}`、`PUT /roles/{id}/domains/{p}`、`PUT /roles/{id}/delegation`、`PUT /grants/{id}`、`POST /grants/{id}/revoke`）强制携带对象级 `X-Expected-Revision`。
  - `X-Policy-Revision` 在成功管理响应中返回，写接口上为**可选头**：仅在管理员通过 `POST /preview` 确认高影响结构变更（调区、停用节点、改共享角色/委派或改归属）时回传以锁定结构基线；单对象常规编辑（如改单店开业日期、改单个授权）不强制竞争全租户版本，避免多店并发 409 冲突风暴。
  - 创建类与会话切换写命令（`PUT /catalog`、`PUT /workspace`、`POST /nodes`、`POST /roles`、`POST /grants`、`PUT /me/context`）强制携带 `Idempotency-Key`（请求 UUID）。相同主体、目标、键和摘要返回原回执；异内容同键返回 409 `REQUEST_CONFLICT`；幂等记录默认保留 24 小时。
- Cookie 为 HttpOnly、Secure、SameSite=Lax/Strict 同源。管理工作区会话（`__Host-iam-workspace`）与业务会话、及后续 M3 申请会话（`__Host-iam-join`）严格隔离，绝不混用。带凭据响应禁止缓存，敏感码、令牌与完整手机号不入日志。

## 2. 目录、组织和授权管理

下表路径相对 `/api/v2/tenants/{tenant_id}`，首行除外。**角色创建、编辑、产品域权限配置与委派设置由企业专用管理员（`TENANT_ADMIN`）独占**；受委派个人（`DELEGATE`）仅保留角色分配（`ASSIGN`）、组织受限管理与成员受限管理。

| 方法与路径 | 输入和结果 |
|---|---|
| `PUT` 发布前缀下 `/catalog` | 递增 `version`、完整 `permissions`（业务产品禁传 `DELEGATED`）、`templates`（含 `scope_type`）。同版本同内容幂等，冲突或回退 409。缺失项转 `RETIRED` 留历史不重用，发布时不跨租户锁人。 |
| `GET /products` | 返回当前视角可见的已订产品与 IAM 公共管理域摘要（`TENANT_ADMIN` 与 `DELEGATE` 均可用）。 |
| `GET` / `POST /nodes`、`GET` / `PATCH /nodes/{node_id}`、`POST /nodes/batch` | `org.read`、`org.create`、`org.update`、`org.move`、`org.status` 分开检查。总部由建租初始化，`POST /nodes` 禁止 `kind=HQ`。`GET /nodes` 支持 `status` 筛选；`GET /nodes/{id}` 与 `POST /nodes/batch` 回显 `effective_status` 与 `ancestor_path`。资料编辑、调区、启停独立提交；无 `DELETE`。 |
| `POST /preview` | 按拟执行动作授权，区分 `GRANT_CREATE`（`id` 为 `membership_id`）与 `GRANT_UPDATE`（`id` 为 `grant_id`）。返回受影响人数、门店数、重登提示、`policy_revision` 及最多 20 条受影响人员/角色抽样 `affected_samples`。 |
| `GET /members`、`/members/{membership_id}/access` | `member.read`。`GET /members` 支持按 `query`、`node_id`、`role_id`、`status`（`ACTIVE`/`DISABLED`）筛选并返回状态与脱敏手机号，受托人自动按 `USE` 范围裁剪。`access` 返回归属、管辖与授权明细（前端配 `POST /nodes/batch` 一次回显节点名）。 |
| `PUT /members/{membership_id}/affiliations` | `member.assign`。完整替换 `belong_node_ids` 与 `manage_node_ids`。`ORG_SUBTREE` 与 `OWN_STORES` 留空 `use_node_ids` 的授权自动跟随新管辖/归属一次生效；若已有显式收窄节点落出新范围则拒绝并提示先调授权。 |
| `GET /products/{product_id}/permissions`、`/templates` | `role.read`。只返回可见域目录与只读模板。 |
| `GET` / `POST /roles`、`GET` / `PATCH /roles/{role_id}`、`GET /roles/{role_id}/holders` | `GET /roles` 与 `GET /roles/{id}` 检查 `role.read`；`POST /roles`、`PATCH /roles/{id}`（`name`/`status` 均可选，至少填一项）与 `GET /roles/{id}/holders` 由 `TENANT_ADMIN` 独占。`holders` 分页返回角色全企持有人（含暂禁成员）；受托人按角色筛选自身 `USE` 范围内成员统一走 `GET /members?role_id=...`。内置角色只读不可改。 |
| `PUT /roles/{role_id}/domains/{product_id}` | `TENANT_ADMIN` 独占，替换该产品域的范围策略与权限。自定义角色已有持有人时禁止直接更换该域的范围策略。传空权限集仅清空该域权限并保留域行，禁止新授。不可配置项、已退役码或未订购产品不得新增写入；停订期间允许停用角色。 |
| `GET` / `PUT /roles/{role_id}/delegation` | `GET` 查可分配清单，`PUT` 由 `TENANT_ADMIN` 独占。`Delegation` 仅含 `assignable_roles`（目标业务角色与产品），禁止包含 IAM 公共管理域角色；源管理角色在公共管理域为非 `TENANT` 策略时，禁止在 `assignable_roles` 中配置 `TENANT` 策略目标角色。 |
| `POST /members/{membership_id}/grants`、`PUT /grants/{grant_id}`、`POST /grants/{grant_id}/revoke` | `grant.assign` / `grant.revoke`。`PUT /grants/{id}` 仅提交 `GrantNodes`（不可换角色/产品）。`assign_node_ids` 可选且仅允许在 IAM 管理域授权中配置（仅 `TENANT_ADMIN` 可设；非 `TENANT` 策略须显式配置节点，`TENANT` 策略可留空表示全企业）。受托人仅可分配 `assignable_roles` 且受 `assign_node_ids` 约束；仅管理域策略为 `TENANT` 的全企业受托人可按白名单分配 `TENANT` 策略业务角色，非 `TENANT` 策略受托人（即使选总部节点）禁止分配 `TENANT` 策略角色。停订期仍允许调用 `revoke`。 |

### 巡店执行总监的发布与授权

巡店发布方在 `PUT /catalog` 的完整 `templates` 中提交以下一项。它与督导同用 `ORG_SUBTREE`，各自的操作集独立。执行总监可按条件处理接任的巡查，不包含 `inspection.create`。其他产品按各自模板声明范围，IAM 不按角色名称推断策略。

<!-- schema: TemplateInput -->
~~~json
{
  "template_code": "DIRECTOR",
  "name": "执行总监",
  "scope_type": "ORG_SUBTREE",
  "permission_codes": [
    "memo.create", "memo.own.read", "memo.handover.assign",
    "memo.card.create", "memo.convert", "inspection.received.read",
    "inspection.card.create", "inspection.card.update", "inspection.card.discard",
    "inspection.evaluate", "inspection.confirm", "action.read",
    "action.rectify.review", "action.prep.review", "action.prep.complete",
    "action.prep.close", "action.plan.progress", "action.plan.review",
    "action.plan.create", "action.transfer", "action.defer",
    "handover.reviewer.receive", "handover.inspection.receive", "memo.ai.retry",
    "notification.read", "notification.mark"
  ]
}
~~~

管理员为某次任职分配巡店域的执行总监角色时，`role_id` 取该租户实例化后的角色 ID，`product_id` 为巡店产品 ID。请求中必传 `use_node_ids`，不能在个人授权上另传 `scope_type`。

<!-- schema: GrantInput -->
~~~json
{
  "role_id": "77777777-7777-4777-8777-777777777777",
  "product_id": "33333333-3333-4333-8333-333333333333",
  "use_node_ids": []
}
~~~

- 传 `[]` 时跟随当前任职所有 `MANAGE` 节点及下级。无管辖时门店范围为空，不能按全企、所属门店或其他角色补足。
- 非空数组只允许管辖子树内的收窄根。超出管辖时拒绝。修改管辖导致收窄根失效时，按上表先调整授权。
- `/scope` 和 `/check` 均按该产品域、同一授权及当前视角求交。即使覆盖总部也不能据此取得租户级配置权。实际接任还须验证业务责任。

### IAM 公共管理域权限目录（`00000000-0000-0000-0000-000000000001`）

随 IAM 部署初始化，仅 `WEB` 端可用、非候选资格（`qualification=false`）、业务产品发布方不可写。`TENANT_ADMIN` 天然具备全企业全部管理能力；以下权限码用于配置可授予个人（`DELEGATE`）的受限管理角色：

| 权限码 | 模块 | `scope_kind` | 说明 |
|---|---|---|---|
| `org.read` | 组织与门店 | `DELEGATED` | 查看 `USE` 范围内组织树、门店与批量节点回显 |
| `org.create` | 组织与门店 | `DELEGATED` | 在 `USE` 范围内创建非总部节点与门店 |
| `org.update` | 组织与门店 | `DELEGATED` | 编辑 `USE` 范围内节点名称与门店通用/经营资料 |
| `org.move` | 组织与门店 | `DELEGATED` | 在 `USE` 范围内调区（须同时覆盖原父分支、目标分支与本节点） |
| `org.status` | 组织与门店 | `DELEGATED` | 启停或归档 `USE` 范围内非总部节点 |
| `member.read` | 成员与授权 | `DELEGATED` | 查看 `USE` 范围内成员列表（支持按 `role_id` 筛选）与访问明细 |
| `member.assign` | 成员与授权 | `DELEGATED` | 调整 `USE` 范围内他人的归属与管辖（禁止修改本人） |
| `role.read` | 角色目录 | `DELEGATED` | 查看可见产品域、权限目录、模板、角色与委派配置 |
| `grant.assign` | 成员与授权 | `DELEGATED` | 在 `ASSIGN` 范围与 `assignable_roles` 内为他人分配或编辑授权（禁自授；仅管理域策略为 `TENANT` 的受托人可按白名单授 `TENANT` 角色） |
| `grant.revoke` | 成员与授权 | `DELEGATED` | 撤销 `ASSIGN` 范围与 `assignable_roles` 内他人的授权 |

> 角色定义（`POST /roles`、`PATCH /roles/{id}`、`PUT /roles/{id}/domains/{p}`）、角色全企持有人查询（`GET /roles/{id}/holders`）、委派配置（`PUT /roles/{id}/delegation`）以及 V1 成员禁删/定向邀请在第一轮统一由 `TENANT_ADMIN` 独占，不纳入个人可分配权限码；M3 落地后再按需启用 `join.code.manage`、`join.review`。

### 门店经营资料

| 字段 | 含义 | 创建与编辑 |
|---|---|---|
| `lifecycle_stage` | `PREPARING` 筹备期、`RAMP_UP` 爬坡期、`REGULAR` 正常运营期 | 创建门店必填，编辑可省略，不接受 `null` |
| `planned_opening_date` | 预计开业日期 | 创建可省略，编辑传 `null` 清空 |
| `actual_opening_date` | 实际开业日期 | 创建可省略，编辑传 `null` 清空 |
| `address` | 门店地址 | 创建可省略，编辑传 `null` 清空 |

仅 IAM 管理端按 `org.create` 或 `org.update` 及对应范围写入。日期为门店当地有效自然日，不带时刻或时区。非门店携带门店专属字段或日期非法返回 `400 INVALID_REQUEST`。仅更新展示或经营资料递增 `org_directory_version`，**不触发 `BLOCKED` 保护态与强制重登**。

建店请求体示例：

<!-- schema: NewNode -->
~~~json
{
  "kind": "STORE", "name": "杭州一店", "store_code": "HZ01",
  "parent_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  "lifecycle_stage": "PREPARING", "planned_opening_date": "2027-03-01"
}
~~~

开业后更新经营阶段、实际开业日期并清空地址，预计日期保持原值：

<!-- schema: EditNode -->
~~~json
{"lifecycle_stage":"RAMP_UP","actual_opening_date":"2027-03-03","address":null}
~~~

读取 `Node` 的门店记录时返回自身状态 `status`、继承计算后的 `effective_status`、编码、阶段和两项日期（未知返回 `null`），单查与批量接口可带 `ancestor_path` 供面包屑与历史快照使用：

<!-- schema: Node -->
~~~json
{
  "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "parent_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  "kind": "STORE", "name": "杭州一店", "store_code": "HZ01",
  "status": "ACTIVE", "effective_status": "ACTIVE", "revision": 2,
  "directory_version": 5, "lifecycle_stage": "RAMP_UP",
  "planned_opening_date": "2027-03-01", "actual_opening_date": "2027-03-03"
}
~~~

委派配置仅保留可分配的目标业务角色/产品（`ASSIGN`）：

<!-- schema: Delegation -->
~~~json
{
  "assignable_roles": [
    {
      "role_id": "55555555-5555-4555-8555-555555555555",
      "product_id": "77777777-7777-4777-8777-777777777777"
    }
  ]
}
~~~

## 3. 业务会话与服务间取权

**前端**　巡店 `GET /api/v2/me` 返回最小资料，可选 `actions` 查询参数按需探测首页动作；各业务页面通过 `POST /api/v2/me/actions` 一次探测本页最多 32 个按钮动作（带目标 `store_ids` 与 `purpose`）。`GET /api/v2/me/roles` 返回角色摘要（含 `can_use_tenant_view`）；`GET /api/v2/me/nodes?role_id=...&purpose=...` 按必填 `purpose`（无默认值，省略返回 `400 INVALID_REQUEST`）分页加载可选分支或门店；`PUT /api/v2/me/context` 传 `role_id`（可选 `grant_id` 与可选 `view`），仅选角色时进入 `SELECT_VIEW`，原视角仍符合则保留。

下方示例中用户选中督导角色和管辖范围内的杭州一店。首次读取 `GET /api/v2/me` 取得 `X-Session-Ref` 和 `X-Context-Version`，后续 `/me/*` 请求均须携带这两个头。Web BFF 会话恢复与小程序共用 `Profile` 结构；旧版 `/api/v1/me/role` 不得作为 V2 失败回退。

<!-- schema: Profile -->
~~~json
{
  "account_id": "11111111-1111-4111-8111-111111111111",
  "display_name": "林禾",
  "client_id": "cli_demo",
  "tenant_id": "22222222-2222-4222-8222-222222222222",
  "membership_id": "44444444-4444-4444-8444-444444444444",
  "session_ref": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "context_version": "8",
  "access": "READY",
  "selection": {"role_id": "55555555-5555-4555-8555-555555555555", "grant_id": "66666666-6666-4666-8666-666666666666"},
  "view": {"kind": "STORE", "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
  "view_name": "杭州一店",
  "available_actions": ["inspection.create"]
}
~~~

**内网**　均为 POST 只读，路径相对 `/internal/iam/v2/tenants/{tenant_id}`。产品由 mTLS 服务证书确定，`subject` 由业务端从已验签会话构造。

| 路径 | 判定与返回 |
|---|---|
| `/auth-state` | **统一原子回源**（合并原五态与 V2 版本）。单次 `REPEATABLE READ` 校验会话归属、`authn_seq > reauth_floor` 与保护态，返回完整七态快照与有效期。须重登返回 401 `REAUTH_REQUIRED`，保护中返回 503 `AUTH_STATE_UNAVAILABLE`。 |
| `/roles`、`/nodes`、`/context` | 本人角色摘要（含 `can_use_tenant_view`）、按角色与必填 `purpose`（无默认值，省略返回 `400 INVALID_REQUEST`；在当前有效授权范围内按 `effective_status` 过滤：`NEW` 仅 `ACTIVE`，`OPEN` 含 `ACTIVE`/`DISABLED` 且不含 `ARCHIVED`，`HISTORY` 含 `ACTIVE`/`DISABLED`/`ARCHIVED`）分页查节点、角色与可选视角复验（接受 `role_id`、可选 `grant_id` 与可选 `view`，返回权威 `binding` 与 `view_name`）。 |
| `/scope` | **范围谓词解析**。按当前视角、单操作与 `purpose` 返回 `ScopeDescriptor`（`ALL_TENANT`、`SUBTREE_ROOTS`、`STORE_IDS`、`FILTER_REQUIRED` 或 `NONE`）。巡店凭同 `org_authz_version` 本地副本一次 SQL 过滤，万店列表无需分批调 `/filter`。 |
| `/check` | 核验 1–32 个操作与 0–200 家门店（空店集仅限 `scope_kind=TENANT` 或无店 `RESOURCE` 操作）。返回整体 `allowed`/`restriction` 与逐项 `operation_results`，业务写校验看 `allowed`，页面按钮探测一次取完。 |
| `/filter` | 无本地组织副本的产品、或 `/scope` 返回 `FILTER_REQUIRED`（超过 200 家离散显式授权门店）时，按单操作分批过滤门店集。 |
| `/stores/batch` | 按当前操作和目标批量回显门店资料及 `ancestor_path`。无权 ID 不返回。 |
| `/candidates`、`/eligibility` | 分配前查询与逐人复验。两者都必须指定 `candidate_scope` 和 `purpose`（`NEW`、`OPEN`、`HISTORY`）。`operator` 与 `job_purpose` 二选一。详见[候选查询与资格复验](03-contract.md#候选查询与资格复验)。 |
| `/jobs/check` | 仅后台按原任职、原授权、`job_purpose` 与目标复验写回，允许无店任务，返回 `Decision`（`max_age_seconds=0`，禁止跨请求缓存）。 |
| `/directory` | 专用同步身份分页构建只读组织副本（单页最多 500 条）。首页全量省略 `since_directory_version`；日常传上次 `org_directory_version` 仅增量拉取变更节点，避免因改名/改开业日期触发全量重拉。 |

核验林禾当前在杭州一店发起巡查与导出的示例（一次返回整体结果与逐操作明细）：

<!-- schema: Check -->
~~~json
{
  "subject": {
    "account_id": "11111111-1111-4111-8111-111111111111",
    "membership_id": "44444444-4444-4444-8444-444444444444",
    "client_id": "cli_demo", "sid": "33333333-3333-4333-8333-333333333333"
  },
  "context": {
    "role_id": "55555555-5555-4555-8555-555555555555",
    "grant_id": "66666666-6666-4666-8666-666666666666",
    "view": {"kind": "STORE", "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
    "context_version": "8"
  },
  "operations": ["inspection.create", "inspection.export"],
  "store_ids": ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
  "purpose": "NEW", "org_authz_version": 28, "authz_version": 103
}
~~~

<!-- schema: Decision -->
~~~json
{
  "allowed": false,
  "restriction": "DENY",
  "operation_results": [
    {"operation": "inspection.create", "allowed": true, "restriction": "NONE"},
    {"operation": "inspection.export", "allowed": false, "restriction": "DENY"}
  ],
  "org_authz_version": 28,
  "authz_version": 103,
  "max_age_seconds": 15
}
~~~

西区督导在西区视角查询巡查列表时，IAM 返回子树根节点范围谓词供巡店结合同版本本地副本一次 SQL 过滤：

<!-- schema: ScopeDescriptor -->
~~~json
{
  "allowed": true,
  "mode": "SUBTREE_ROOTS",
  "restriction": "NONE",
  "root_node_ids": ["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"],
  "org_authz_version": 28,
  "authz_version": 103,
  "max_age_seconds": 15
}
~~~

### 候选查询与资格复验

从 `3.0.0-draft.4` 起，`CandidateQuery` 和 `CandidateBatch` 新增必填字符串 `candidate_scope`，无默认值。缺失、空值、布尔值、未知枚举或旧式开关均返回 `400 INVALID_REQUEST`。调用方需同步升级。此字段只控制候选授权能否参与筛选，不改变角色的 `scope_type`、操作人的权限或业务用途 `purpose`。

| candidate_scope | 适用场景 | 对每条授权的判断 |
|---|---|---|
| `ALLOW_SELF` | 分配或改派具体责任、选择被评价人、指定交班接收人。排班对象同理 | 允许普通授权及有明确本人关系的 `SELF` 授权。分配后才建立的本人关系无需预先存在。没有本人语义的职责不能凭 `SELF` 入选 |
| `EXCLUDE_SELF` | 全店兜底管理、整区接管或职责明确要求非本人范围 | 跳过 `SELF` 授权，继续检查该任职的其他授权。须另验实际管理操作与完整数据范围，不能仅凭非 `SELF` 入选 |

**调用边界**　产品服务端从实际单据、操作及目标职责确定策略、`required_operations` 和全部 `store_ids`，不得透传前端指定的策略。IAM 校验证书绑定产品和用途，交互请求核 `operator` 的当前会话、视角及发起操作，后台请求核获准的 `job_purpose`（可扩展大写编码）。调用方无权使用该场景时拒绝请求，不降级改用另一策略。

**逐人判定**　候选人无需在线或选中角色。检查账号、租户、任职、产品和订阅在对应 `purpose` 下的有效性。仅考虑同租户、同产品域内角色及授权均有效的记录。先按策略过滤授权，再要求同一条有效授权满足全部 `required_operations`（1–32 项）及 `store_ids`（0–200 家，含主店及全部来源店）。不能跨角色或跨授权拼接。对 `SELF`，仅取本次任职直接 `BELONG` 的门店，`use_node_ids` 留空不收窄，非空取交集，禁止借用 `MANAGE`。仅真正无店的租户级或无店资源操作可传空店集，仍须满足权限类型约束，不得用空数组绕过涉店校验。

**查询与复验**　`/candidates` 可按 `membership_ids` 限定人选，符合后按任职去重分页。游标绑定调用主体、授权版本、`candidate_scope`、所需操作、目标店、用途及人选条件，条件变化须重新查询。业务端排除离职交接中、职责冲突等不合格人选。保存选择、正式派单、转派、交接及后台发送前，按同一职责策略与用途重新解析完整目标并调用 `/eligibility`。条件或版本已变化时不得沿用旧结果。请求须带 1–200 个不同的 `membership_ids`，每个任职恰有一条 `eligible`，按 ID 对应。缺项、重复、未知或失败时不派单、不投递，不自动换人。明确不合格的任职不可选用。

**分配后**　产品按单据版本和业务条件写入具体任职关系，后续读写再核当前授权、对象状态和本人关系。候选资格不能代替 `/check`，也不能让 `qualification=true` 的资格码成为执行操作。

以下示例为督导确认巡查时在杭州一店选择整改执行人。发起方需有 `inspection.confirm`，候选方须同时具备待办读取和整改执行能力。提交时复验选中的任职。

<!-- schema: CandidateQuery -->
~~~json
{
  "candidate_scope": "ALLOW_SELF",
  "purpose": "NEW",
  "required_operations": ["action.read", "action.rectify.execute"],
  "store_ids": ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
  "operator": {
    "subject": {
      "account_id": "11111111-1111-4111-8111-111111111111",
      "membership_id": "44444444-4444-4444-8444-444444444444",
      "client_id": "cli_demo", "sid": "33333333-3333-4333-8333-333333333333"
    },
    "context": {
      "role_id": "55555555-5555-4555-8555-555555555555",
      "grant_id": "66666666-6666-4666-8666-666666666666",
      "view": {"kind": "STORE", "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
      "context_version": "8"
    },
    "org_authz_version": 28, "authz_version": 103,
    "operation": "inspection.confirm"
  }
}
~~~

<!-- schema: CandidateBatch -->
~~~json
{
  "candidate_scope": "ALLOW_SELF",
  "purpose": "NEW",
  "required_operations": ["action.read", "action.rectify.execute"],
  "store_ids": ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
  "membership_ids": ["77777777-7777-4777-8777-777777777777"],
  "operator": {
    "subject": {
      "account_id": "11111111-1111-4111-8111-111111111111",
      "membership_id": "44444444-4444-4444-8444-444444444444",
      "client_id": "cli_demo", "sid": "33333333-3333-4333-8333-333333333333"
    },
    "context": {
      "role_id": "55555555-5555-4555-8555-555555555555",
      "grant_id": "66666666-6666-4666-8666-666666666666",
      "view": {"kind": "STORE", "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
      "context_version": "8"
    },
    "org_authz_version": 28, "authz_version": 103,
    "operation": "inspection.confirm"
  }
}
~~~

## 4. 缓存、JWT 与错误

V2 业务 JWT 直接携带 **`authz_version`** 声明（签发时锁定，随 `sid` 不可变），取消独立的 `iam:session:authz:S` 键。业务端每次受保护请求校验原五键与以下 V2 键（键名中 `T`/`M`/`P` 分别为租户、任职、产品 UUID）：

| Redis 键 | 值与失效 |
|---|---|
| `iam:org:authz:T` | `org_authz_version` 或 `BLOCKED`；仅组织结构变更（建节点、调区、启停、归档）受 guard 保护 |
| `iam:authz:T:M:P` | `authz_version` 或 `BLOCKED`；改权先保护、再提交、后发布 |
| `iam:org:dir:T` | `org_directory_version`（纯单调通知版本号，**不写 `BLOCKED`**）；仅用于触发业务端增量调 `/directory` |

任一鉴权键缺失或 Redis 异常时，统一单次调用 `/internal/iam/v2/tenants/{tenant_id}/auth-state` 原子回源并回填；遇 `BLOCKED` 立即暂停并返回 503。将 JWT 中 `authz_version` 与权威 `iam:authz:T:M:P` 比对，落后即直接要求 `401 REAUTH_REQUIRED`，禁止自动刷新升级。短缓存键包含租户、任职、产品、客户端、`sid`、角色、授权、视角、上下文版本、`org_authz_version`、`authz_version`、用途、操作及完整目标集；TTL 取建议值、30 秒、订阅剩余和会话剩余最小值。仅展示资料变更不改动 `org_authz_version`，短缓存持续有效。业务状态、最终接任、写回和投递前资格不跨请求缓存。

| HTTP | `code` | 消费动作 |
|---|---|---|
| 400 | `INVALID_REQUEST` | 修正字段、必填头或批量大小 |
| 401 | `REAUTH_REQUIRED`、`SESSION_REVOKED` | 停止操作，清除受影响视图，弹窗提示用户主动登录。禁止进入令牌自动刷新或小程序静默 `wx.login()` 分支 |
| 403 | `ACCESS_DENIED`、`PRODUCT_NOT_SUBSCRIBED`、`SCOPE_DENIED` | 停止当前操作，重取可用入口。查询正常但判定不通过时 `/check` 或 `/scope` 可返回 200 + `DENY`，业务对外转 403 |
| 404 | `NOT_FOUND` | 目标不存在或不可见，不泄露他租信息 |
| 409 | `VERSION_CONFLICT`、`ROLE_CONTEXT_CHANGED`、`CURSOR_STALE`、`REQUEST_CONFLICT` | 丢弃旧结果，重读上下文或对象版本，禁止自动重放旧写入 |
| 429 / 503 | `RATE_LIMITED`、`AUTH_STATE_UNAVAILABLE` | 遵循 `Retry-After`（秒）或正文 `retry_after`，停止依赖结果的操作，不得推断离企 |
| 500 | `INTERNAL_ERROR` | 携 `request_id` 查审计，确认结果后再决定是否用同一幂等键重试 |

<!-- schema: Error -->
~~~json
{"code":"REAUTH_REQUIRED","message":"您的门店或角色权限已变更，请重新登录。","request_id":"demo-reauth-001"}
~~~

原 OAuth 令牌端点仍遵循既有 OAuth 错误结构；业务端优先通过缓存/回源识别 `REAUTH_REQUIRED`，刷新遇 `invalid_grant` 时统一引导主动重登。原有身份核验、定向邀请、微信收件人接口继续执行原协议，使用新版业务资格时额外核查 V2 授权。Q16、Q17 均无默认请求字段、响应值或独立错误码。

## 5. M3 后置范围备忘（本轮不实施）

扫码入企与审核在 M4 巡店切换稳定后单独引入，届时新增独立申请人会话 Cookie（`__Host-iam-join`，与 `__Host-iam-workspace` 隔离），并落实以下已确认修订：

- 仅提供 H5 扫码入口（含微信内直接扫码打开）+ 短信核验，不单独做小程序原生入企链路。
- `POST /api/v2/join/verify` 仅签发绑定已验证手机号的临时申请会话，**延迟到 `POST /api/v2/join/applications` 提交时才创建新个人账号**（避免缺 `display_name` 与幽灵账号）。
- 申请码过期或手动撤销仅禁止新申请提交，不自动作废已提交的待审申请。
- 审核列表与详情展示申请人脱敏手机号与目标店名；申请人端补充 `GET /api/v2/join/applications` 及脱离失效码的本人状态重验路径。
