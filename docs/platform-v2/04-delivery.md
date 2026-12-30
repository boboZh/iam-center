# 公共底座 V2 · 开发与联验计划

[需求与验收](01-requirements.md) · [数据](02-database.md) · [接口](03-contract.md)

本计划使用 V2-M0 至 V2-M4，与旧 IAM–Store 的里程碑分开。当前交付 M0 修订设计稿与可执行验证样本。下面开发卡均未实施，不预设工期、上线日期或生产环境。每卡由执行者完成测试、修复与回归，并在对应仓库 roadmap 记录验证环境、结果和未验项。

## 1. 顺序与交付条件

第一轮依次交付 **M1（组织）→ M2（授权与受限委派）→ M4（巡店切换）**，巡店切换沿用现有手机号定向邀请 + V2 授权。**M3（扫码入企与审核）与 M4 解耦并单独后置**，待 M4 切换稳定后再连同扫码链路修订一并实施。M4 只在隔离联调环境启用新路由，避免在同一租户里同时维护两套数据；两仓合同验证通过后统一切换。

### 第一轮交付（M1 / M2 / M4）

| 卡号 | 仓库与改动 | 前置 | 交付与验证 |
|---|---|---|---|
| M0-01 | IAM 文档，巡店引用 | Q18 | 需求 R01–R14、17 表 DDL、44 操作 OpenAPI 与验收矩阵；明确第一轮范围与 M3 后置边界。 |
| M0-02 | IAM、巡店契约 | M0-01 | 在空库验证基线与 17 表增量，校验 OpenAPI 与示例。开发时拆分发布、IAM、巡店子集与错误映射，以 `3.0.0-draft.4` 重新生成消费子集、夹具和版本锁，核对两条候选接口的必填字段。 |
| M1-01 | IAM migrations、tenant、org | M0-02 | 组织状态（拆分 `org_authz_version` 与 `org_directory_version`）、树（总部禁停、归档终态）、门店（编码去重、地址/经营阶段/开业日期可置空）、归属与管辖。建租事务建根，校验 V17 后空库安装。AC01 |
| M1-02 | IAM org、admin | M1-01 | 树查询（含 `status` 筛选）、单查、批量回显（含 `effective_status` 与 `ancestor_path`）、增改、调区预览、停用、归档及成员关系替换。验证改资料不递增 `org_authz_version`/`policy_revision`、单对象并发写不撞全租户版本。AC01、AC11、AC14 |
| M1-03 | IAM web/apps/admin | M1-02 | 组织页、门店资料（经营阶段、开业日期与地址清空）、成员归属与管辖，空态、同名分辨、影响抽样、版本冲突和失效节点。角色与改权提示在 M2 贯通。AC01、AC06 |
| M2-01 | IAM rbac、product，巡店目录生成 | M1-01 | 公共管理域（10 项受委派权限）与产品发布入口、目录、版本、含 `scope_type` 的模板、多产品同名内置模板隔离、停订（保留撤权/停用角色）与废弃。对照下表清点 83 项，按[巡店首版内置角色](01-requirements.md#巡店首版内置角色)核对 6 个模板与 140 条关联。AC02 |
| M2-02 | IAM rbac、tenant | M1-02、M2-01 | `TENANT_ADMIN` 独占角色定义、角色全企持有人查询与 `ASSIGN`-only 委派；`MANAGE` 与 `ORG_SUBTREE` 对称继承（留空 `use_node_ids` 自动跟随）、`ASSIGN` 节点限管理域、仅管理域策略为 `TENANT` 的全企受托人可按白名单授 `TENANT` 角色（非 `TENANT` 策略含选总部者禁授且配置期拦截）与预览抽样。AC03、AC04 |
| M2-03 | IAM auth、token、infrastructure | M2-02 | V2 JWT 增 `authz_version` 声明；统一原子回源 `/auth-state`（取消 `iam:session:authz:S`）；主动重登门槛（含多租户 `/oauth2/authorize` 与 SSO 轮换）、`__Host-iam-workspace` 个人工作区会话、仅结构/授权变更走 guard/`BLOCKED`/Outbox、高扇出分批与离企 `REMOVED` 联撤、结构化前后审计。AC07、AC08、AC12、AC14 |
| M2-04 | IAM 内网 API、网关与证书配置 | M2-03 | `/auth-state`、`/roles`、`/nodes`（必填 `purpose` 无默认值，按 `effective_status` 区分 `NEW`/`OPEN`/`HISTORY`）、`/context`（`view` 可选）、`/scope` 范围谓词、`/check` 逐操作返回、`/filter`、`/stores/batch`、`/candidates`/`/eligibility`（必填 `candidate_scope` 和 `purpose`，`operator` 与 `job_purpose` 二选一，按单条授权筛选）、`/jobs/check` 与 `/directory` 增量同步。AC04、AC05、AC10 |
| M2-05 | IAM 管理 BFF、个人工作区及管理站 | M1-03、M2-03 | `GET/PUT /workspace` 与 `/products` 入口，区分专用管理与个人 `DELEGATE`（仅开放 `ASSIGN` 与组织/成员受限页；受托人按角色查人走 `/members?role_id=...`）。角色配置、全企持有人查看（仅专用管理员）、影响抽样、重登提示。移除新版产品管理员名单。AC02、AC03、AC07 |
| M4-01 | 巡店 docs/contracts、server/prisma、infra | M2-04 | V2 消费子集、严格类型与夹具，覆盖两种候选策略及漏传拒绝。独立测试库、通用 `org_nodes` + `stores` 只读副本（按 `since_directory_version` 增量同步，含经营阶段与日期置空）、`role_sessions` 改造与幂等字段。保留原测试环境对照。AC05、AC10、AC11 |
| M4-02 | 巡店 auth、permissions、members、BFF | M4-01、M2-05 | 改造 `RoleSessions.view`、`ProfileService`、`IamService`、`AuthorizationService`、`MemberDirectory`。解析 JWT `authz_version`、单次回源 `/auth-state`、`/me/nodes` 校验并透传必填 `purpose`（无默认值）、`/scope` 结合同版本副本过滤、`/check` 批量动作探测、失败关闭。AC04–AC08、AC10 |
| M4-03 | 巡店 admin-web、miniapp | M4-02 | 改造本人资料解析、角色/视角选择器（含 `can_use_tenant_view`）、`POST /api/v2/me/actions` 按钮探测、门店按 `purpose` 分页、迟到请求、草稿恢复与小程序显式重登弹窗（禁静默 `wx.login()`）。移除本地维护与经营阶段编辑。AC05–AC07、AC12 |
| M4-04 | 巡店业务、AI、通知、语音 | M4-02 | 按[巡店候选场景](../../../store-copilot/docs/iam-store-rbac/README.md)区分具体责任和整体接管，核对交班可见性、回执和转派后的本人关系。过滤先于分页和汇总（万店走 `/scope` + 本地副本）。跨店来源、默认人、转派、按 `OPEN` 交接、导出、图片、语音持续核验、补传、后台作业与消息发送按同一规则复验。AC04、AC10–AC13 |
| M4-05 | 两仓联验（第一轮切换） | M2-05、M4-03、M4-04 | 沿用现有手机号定向邀请 + V2 授权，以同一测试场景比对新旧行为，单列有意变化。验证无本地授权回退后下线旧维护路由、页面及写路径，清理冗余表依赖。AC01–AC08、AC10–AC14 |

### 第二轮后置（M3 · 扫码入企与审核，待 M4 稳定后推进）

| 卡号 | 仓库与改动 | 前置 | 交付与验证 |
|---|---|---|---|
| M3-01 | IAM migrations、onboarding、portal | M4-05 | 补齐 `iam_join_code`、`iam_join_application` 两表与独立申请人会话 Cookie（`__Host-iam-join`）。仅做 H5 扫码（微信内直接扫码打开）+ 短信核验；延迟至提交申请时建新账号；码过期/撤销仅阻新提交不废止存量待审；提供本人申请列表及脱离失效码的重验查结果路径。AC09 |
| M3-02 | IAM onboarding、tenant、管理工作区 | M3-01 | 审核列表（展示脱敏手机号与目标店名）、同屏分店选角、拒绝原因、审批幂等与审计、审批通过后产品进入引导。验证与定向邀请并发、离企重入、审批中停店及撤委派。AC09 |

M4-01 可在 M2 内网接口稳定后准备夹具，M4 完整切换不再等待 M3。IAM 在新环境是唯一组织与角色写入方。排班和记账接入另排，不把尚未开发的产品当作已完成样板。

## 2. 巡店权限目录拆分

以[现行权限矩阵](../../../store-copilot/docs/iam-store-rbac/03-permission-matrix.md)和[生成结果](../../../store-copilot/server/src/modules/permissions/catalog.ts)为源核对，现行 83 项分组如下。保留原矩阵供旧版本生成与回归，V2 另建发布清单。名称调整不等于自动赋权。

| 旧项 | 数量 | V2 处理 |
|---|---:|---|
| `region.read/create/update/status/delete` | 5 | 查询与维护归 IAM，删除能力退出，改为归档。业务选店不要求管理权限 |
| `store.read/create/update/status/move` | 5 | 通用与经营资料归 IAM。巡店移除原 `store.update` 写入，不自动转换为 IAM 管理权限 |
| `member.read`、`grant.read/create/update/revoke` | 5 | 企业人员和授权管理归 IAM。巡店按职责查询候选与交接，不开放全企业通讯录 |
| `role.read/create/copy/update/disable/delete/permissions.update`、`delegation.update` | 8 | IAM 角色和委派管理，第一轮收归 `TENANT_ADMIN` 独占；删除按停用与保留引用处理 |
| 其余业务操作与资格，含 `store.default.read/update` | 60 | 逐项复核客户端、`scope_kind`、`qualification`、`configurable` 和实际责任；保留默认人、业务配置、派单、复核与交接 |

原 163 条关联中，23 条随组织及授权管理移出。保留五个业务模板的 125 条关联，另将原产品管理员剩余的 15 条关联交给「总部运营」模板，合计 60 个权限码、140 条模板关联。总部运营只含默认人 2 项、交接 2 项、离职 3 项、标签 4 项、关键词 2 项、业务规则 2 项。按需显式授予，不按旧身份或名单自动换授。

巡店内置店员、兼职店员模板均用 `OWN_STORES`。核对公共交班读取、指定接收人回执及各项本人职责。保留自定义 `SELF` 角色作为对照，不按模板名称放行。

## 3. 测试数据与切换演练

- **环境**　独立数据库、缓存命名空间、客户端登记、证书和测试账号。以脚本创建甲、乙租户，甲有巡店和测试产品，乙只有巡店。甲有东区 A 店和西区 B、C 店，至少两家同名不同码。账号一在甲为 A 店店长兼西区督导（`MANAGE` 挂西区、`ORG_SUBTREE` 留空 `use_node_ids`），另在乙有独立任职。账号二为受托店长（仅获 `ASSIGN` 与组织查看权限）。账号三通过现有手机号定向邀请入企后再分配 V2 角色。准备有旧任职的返聘员工与禁用员工。
- **业务样本**　覆盖三种经营阶段，验证开业日期与地址从空值到补录及清空、改名/改经营资料仅增量同步 1 行且不阻塞全租户。准备未结任务、跨店来源、待复核、默认责任人、历史单据、待发送通知、离线草稿。调区前后对账 ID、责任、状态和可见范围；原负责人失权后必须有 `OPEN` 交接入口。对 10、10,000 店两组数据重放相同本人请求与列表查询，验证 `/scope` + 本地副本路径，核响应字段、查询计划、回源次数与延迟分位值，不预先宣称容量达标。
- **故障**　多店并发写单对象、共享角色编辑高扇出与离职、调区与旧表单、Redis 缺键单次 `/auth-state` 回源或迟到回填、Outbox 发布失败、mTLS 超时、订阅自然到期、停订期撤权再续订、小程序重登弹窗、语音长连接撤权、后台作业重试。记录拒绝类型、结构化审计和补偿完成时间。
- **切换条件**　业务读写、范围过滤、候选、上传、WebSocket、worker、管理入口全部接入；新旧差异逐项解释；禁止无权写入、旧会话恢复或降级读本地权限。回退演练在隔离环境停用 V2 入口和任务，回到原独立环境，不把旧应用指向 V2 库。不清空已有库，不迁移历史联调数据或双写。
- **联合验收**　执行者先跑自动化与双端页面核对，汇总环境版本、测试证据、未验项和可复现入口。仅真机或实际体验项集中交给用户。关闭本次启动的临时服务。第一轮正式验收以本计划与 AC01–AC08、AC10–AC14 为准，M3 另验 AC09。

### 执行总监范围联验

覆盖 AC01、AC02、AC04、AC07。以[执行总监模板及授权示例](03-contract.md#巡店执行总监的发布与授权)建立单独任职，所属 A 店，管辖西区 B、C 店。每次范围变化都复验旧会话失效和重新登录后的有效范围。

| 场景 | 预期结果 |
|---|---|
| 空 `use_node_ids`，西区新开 D 店，B 店调出 | 生效后覆盖 C、D，不含 A、B。调店不自动转移接任关系 |
| 兼管东、西区，授权收窄至西区 | 只在西区生效。不能添加管辖外的根。移除西区管辖前须先调整收窄授权 |
| 空 `use_node_ids`，无管辖或管辖总部 | 前者提示空范围，所属 A 店不会补入。后者覆盖总部下级但无租户级配置权 |
| 同时有督导和执行总监两份授权 | 选执行总监时发起巡查被拒绝，未接任的巡查不能凭管辖直接读取。切至督导后按 `inspection.create`、目标范围和业务条件判断 |
| 跨产品同名角色或自定义角色 | 仅显式授权的产品域生效。已有持有人时禁止直接更换范围策略，复制不带持有人 |

### AC10 候选与本人关系联验

查询和复验运行同一组数据，覆盖交互与后台、`NEW`、`OPEN`、`HISTORY` 及合法无店职责。以[候选契约](03-contract.md#候选查询与资格复验)为准。

| 场景 | 预期结果 |
|---|---|
| 两接口缺少策略、传未知值或同时传操作人与作业用途 | 均拒绝。更换策略不能复用查询游标 |
| 离线任职仅有 `SELF`，直接所属 A 店，管辖 B 店 | `ALLOW_SELF` 下有相应操作即可选作 A 店执行人、被评价人或指定接收人。B 店、跨 A/B 来源均不合格。增加 B 店归属但授权收窄到 A 店，仍不能选 B 店 |
| 同一任职两条授权分别满足部分操作或部分门店 | 严禁拼接。`EXCLUDE_SELF` 下仅有 `SELF` 时不合格，另有独立满足全部管理要求的授权时仅返回该任职一次 |
| 入选后撤权、调店、停用或复验结果缺失 | 提交、交接或发送前拦截。选择时的结果不能继续使用 |
| 单条转派、批量具体任务交接、整店接管 | 前两者可用 `ALLOW_SELF`，逐单核对新责任人，原执行人不能继续执行。整店接管使用 `EXCLUDE_SELF` 并检查管理能力 |
| 同店交班列表、详情与回执 | 内置店员有读取权时能看公共交班。`SELF` 仅见本人发布和指定给本人的交班。本人发布的公共交班可见，其他公共交班不可见。公共交班无回执，指定交班仅仍可见且有回执权限的指定本人可确认 |

## 4. 检查命令与待定项

本目录用安装了 PyYAML、jsonschema 和 openapi-spec-validator 的 Python 执行 `python3 -B check-contract.py`，SQL 步骤见[数据库验证](02-database.md#4-可重复验证)。正式开发再运行下列项目测试，禁止将设计验证记成业务已通过。

| 工作目录 | 开发验证 |
|---|---|
| `iam-center` | `python3 -B -m unittest discover -s docs/tests`、`mvn -f server/pom.xml -Pintegration verify`，补充管理与个人工作区浏览器测试 |
| `store-copilot/server` | `npm run typecheck`、`npm test -- --runInBand`，另在独立测试库跑权限与并发专项 |
| `store-copilot` | `python3 -B -m unittest discover -s docs/contracts`，验证 IAM 子集与新增示例；分别验证 Web 和小程序构建、选择器与真实登录 |

**Q16、Q17 不纳入本轮功能验收。** 商业方案确认后单独设计计数主体、分配及释放时点、并发与降配。登录限制确认后单独设计登录实例边界与会话替换。二者均不得改变已确定的调店、改权强制重登规则。
