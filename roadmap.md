# 开发进度

> [公共底座 V2 决策](docs/iam-store-rbac/07-platform-v2-decisions.md) · [重构前的进度与测试记录](docs/archive/v1/roadmap.md)
> 文末保留租户编码、邀请及登录决策，供相关任务按章节查阅。

## 2026-12-31 10:06（北京时间） · 确认个人账号原地换绑手机号与单企条件代管方案（Q26）

- **变更内容**　在 [open-questions.md](docs/open-questions.md) 登记 Q26 已确认结论：维持现有全局 `account_id` + 租户 `membership_id` 底层模型不变，采用「本人自助换绑（主路径）+ 单企业独占账号由 `TENANT_ADMIN` 条件协助改号/解绑微信（补充路径）+ 平台管理员兜底」组合方案。明确仅允许换绑至未注册新号（禁自动合并）、换号后递增 `account_token_version` 强退全端会话、默认保留微信绑定、脱敏审计及不迁移既有 `PENDING` 邀请。
- **实施边界**　本轮仅登记产品与安全口径，不阻塞 V2 第一轮（M1/M2/M4）交付，未修改现行 V1/V2 OpenAPI、DDL、业务代码或启动服务；排期落地前再确认 `TENANT_ADMIN` 代改是否必填新号短信确认及历史他企 `REMOVED` 关系的判定口径。
- **验证状态**　完成 `git diff --check` 与文档格式、链接核对；仅更新决策记录，未运行应用测试。

## 2026-12-31 09:57（北京时间） · 集成测试容器共享及跨类隔离

- 每个测试 JVM 只启动一组临时 PostgreSQL 16 和 Redis 7。每个测试类重建 Spring 上下文，使用新建的独立 PostgreSQL 数据库和独享的 Redis 逻辑库。双实例测试共享本类配置，迁移备份恢复使用当前连接的库名。
- 增加两个跨类隔离用例，在两个类中分别创建同名表、占用同名 Redis 键。测试结束后销毁整组临时容器。
- 在 M1-02-M 的独立快照 `9ffd71b62f` 上验证，本次改动涉及的既有测试文件与主工作区基线一致。JDK 21 / Maven 3.9.9 / Docker Desktop，定向 52 项通过，完整 integration verify 共 1,059 项通过，失败、错误及跳过均为 0。64 个集成测试类共启动 PostgreSQL、Redis 各 1 次，Maven 耗时 05:55 min。该结果只用于测试基础设施验证，不代替工作流任何任务的审查或验收。

## 2026-12-30 15:42（北京时间） · V2 节点查询必填 `purpose` 与 M3 后置确认（Q25、OQ-NODE、M3-GATE）

- **变更内容**　在 [open-questions.md](docs/open-questions.md) 登记 Q25（`OQ-NODE`）与 `M3-GATE` 已确认结论，并同步修订 [OpenAPI 草案](docs/platform-v2/openapi.yaml)、[接口契约](docs/platform-v2/03-contract.md)、[需求与验收](docs/platform-v2/01-requirements.md)、[开发计划](docs/platform-v2/04-delivery.md) 及 [契约校验脚本](docs/platform-v2/check-contract.py)：
  - **Q25 / `OQ-NODE`（节点查询必填 `purpose`）**：内网 `POST /internal/iam/v2/tenants/{tenant_id}/nodes`（`searchNodes`）与巡店 `GET /api/v2/me/nodes`（`getNodes`）均将 `purpose` 改为必填、无默认值，省略或传非法值统一返回 `400 INVALID_REQUEST`（与 `/scope`、`/check`、`/filter`、`/stores/batch`、`/jobs/check`、`/candidates`、`/eligibility` 保持一致）。明确按当前有效授权范围内的 `effective_status` 过滤：`NEW` 仅 `ACTIVE`，`OPEN` 含 `ACTIVE`/`DISABLED`（不含 `ARCHIVED`），`HISTORY` 含 `ACTIVE`/`DISABLED`/`ARCHIVED`。同步在 `check-contract.py` 补充两接口必填校验与漏传反例。
  - **`M3-GATE`（继续后置）**：确认 M3 扫码入企与审核维持后置，不纳入首轮（M1/M2/M4-05）可执行范围；待第一轮 M4-05 两仓联验稳定后，由责任人确认另开第二轮规划并补齐 M3 两表 DDL/约束、8 路径/10 操作 OpenAPI 契约与 AC09 细化用例。
- **验证状态**　通过 `check-contract.py` 语法编译（`py_compile`）、Ruby YAML 解析与全量 `required`/`properties` 完整性校验（38 路径、44 操作、51 Schema，确认 `searchNodes` 与 `getNodes` 均必填无默认值 `purpose` 且 `/context` 未受影响）、13 个文档 JSON 示例解析、17 表清单、AC01–AC14 覆盖、表格列数及 `git diff --check`。**未验项（环境限制）**：沙盒内 Python 缺少 `PyYAML`/`jsonschema`/`openapi-spec-validator`，未直接运行 `check-contract.py` 与 `docs/tests`；仅修订设计文档、OpenAPI 与校验脚本，未修改运行代码、数据库迁移或启动服务。

## 2026-12-30 14:58（北京时间） · V2 角色持有人查询与全企受托人授角边界（Q23、Q24）

- **变更内容**　在 [open-questions.md](docs/open-questions.md) 登记 Q23、Q24 已确认结论，并同步修订 [需求与验收](docs/platform-v2/01-requirements.md)、[数据库设计](docs/platform-v2/02-database.md)、[接口契约](docs/platform-v2/03-contract.md)、[OpenAPI 草案](docs/platform-v2/openapi.yaml)、[开发计划](docs/platform-v2/04-delivery.md) 及 [跨仓决策](docs/iam-store-rbac/07-platform-v2-decisions.md)：
  - **Q23（角色持有人查询）**：`GET /api/v2/tenants/{tenant_id}/roles/{role_id}/holders` 收归 `TENANT_ADMIN` 独占，从 `role.read` 与 `member.read` 说明中移除；受委派个人（`DELEGATE`）按角色筛选自身 `USE` 范围内成员统一走 `GET /members?role_id=...`（校验 `member.read` 并按 `USE` 裁剪）。
  - **Q24（全企受托人授 `TENANT` 角色）**：对齐 R05、AC03、接口、数据库与开发卡，明确仅管理域策略为 `scope_type = TENANT` 的全企业受托人可按 `assignable_roles` 白名单分配 `TENANT` 策略业务角色（`assign_node_ids` 可留空表示全企业）；非 `TENANT` 策略受托人（即使 `assign_node_ids` 选总部节点）一律禁止，且 `PUT /roles/{role_id}/delegation` 配置阶段同步拦截。
- **验证状态**　通过 Ruby YAML 解析（38 路径、44 操作、51 Schema）、13 个文档 JSON 示例解析、17 张表清单、AC01–AC14 覆盖、表格列数、文档内链及 `git diff --check` 校验。**未验项（环境限制）**：沙盒内 Python 缺少 `PyYAML`/`jsonschema`/`openapi-spec-validator`，未直接运行 `check-contract.py` 与 `docs/tests`；仅修订设计文档与 OpenAPI 文案，未修改运行代码、数据库迁移或启动服务。

## 2026-12-30 14:50（北京时间） · V2 多产品取权模式分层（Q22）

- **变更内容**　在 [open-questions.md](docs/open-questions.md) 登记 Q22，并在 [07-platform-v2-decisions.md](docs/iam-store-rbac/07-platform-v2-decisions.md) 明确多产品取权模式分层原则与口径：IAM 统一底层组织与授权 17 表模型，消费侧并存“角色优先（巡店沿用）”与“门店优先 + 区域只读预览（记账定案，排班接入时按业务选定）”两种模式。记账明确为先选店/切店、单店内自动合并覆盖该店的有效授权且全部写操作锁定当前门店、大区/跨店统计仅做只读预览（跨区按实际管辖范围计算，写操作须自行切店）。
- **实施边界**　第一轮 M1/M2/M4 仍聚焦巡店交付，未修改 `docs/platform-v2/` 第一轮 OpenAPI、DDL、运行代码或服务；记账所需的门店优先内网扩展接口（跨授权可进门店、按当前店合并鉴权、跨授权只读统计范围）待记账接入前再补充契约并实施。
- **验证状态**　完成文档内链、锚点、表格格式与 `git diff --check` 核对；仅更新决策文档，未修改契约代码或运行应用测试。

## 2026-12-30 11:41（北京时间） · V2 执行总监管辖范围（Q21）

[巡店首版模板](docs/platform-v2/01-requirements.md#巡店首版内置角色)、[发布与授权示例](docs/platform-v2/03-contract.md#巡店执行总监的发布与授权)、数据设计、OpenAPI 说明和[联验计划](docs/platform-v2/04-delivery.md#执行总监范围联验)已对齐。执行总监按 `ORG_SUBTREE` 跟随本人管辖，保留 26 项关联。内置模板中仅督导可发起巡查。

Python 3.11 设计校验通过 44 个操作、51 个模型、34 个正例、57 个反例、14 个验收场景覆盖及 17 张表清单检查。IAM 文档测试 59 项通过。隔离 PostgreSQL 16.16 的建表和样例约束校验通过。未修改运行服务或执行双端联验。

## 2026-12-30 11:36（北京时间） · V2 候选资格（3.0.0-draft.4）

[R11 和 AC10](docs/platform-v2/01-requirements.md)、[接口与示例](docs/platform-v2/03-contract.md#候选查询与资格复验)、数据模型及[联验计划](docs/platform-v2/04-delivery.md)同步 Q20。查询和复验新增必填 `candidate_scope`。V2 设计校验通过 44 个操作、51 个模型、31 个正例、52 个反例、14 个验收场景的覆盖检查及 17 张表的清单核对。现有 IAM 文档测试 59 项通过。未改运行服务或数据库，消费子集和版本锁待发布时同步。

## 2026-12-29 23:55（北京时间） · 公共底座 V2 评审修订（3.0.0-draft.3）

- **设计**　依据 [Q19 评审结论](docs/open-questions.md) 同步修订 [需求](docs/platform-v2/01-requirements.md)、[数据模型与 17 表 DDL](docs/platform-v2/02-database.md)、[接口契约 3.0.0-draft.3（44 操作）](docs/platform-v2/03-contract.md)、[开发计划](docs/platform-v2/04-delivery.md) 及 [跨仓决策](docs/iam-store-rbac/07-platform-v2-decisions.md)：
  - V2 业务 JWT 直接新增 `authz_version` 声明，合并内网回源为单次原子 `/auth-state`，取消独立 `iam:session:authz:S` 键。
  - 受委派个人（`DELEGATE`）收敛为仅 `ASSIGN` 角色分配与组织/成员受限管理；移除 `iam_delegated_permission` 与 `iam_delegated_role.capability`，`Delegation` 仅保留 `assignable_roles`，角色定义与委派收归 `TENANT_ADMIN` 独占。
  - `iam_member_node(MANAGE)` 为所辖节点唯一事实源，`ORG_SUBTREE` 留空 `use_node_ids` 默认继承 `MANAGE`（与 `BELONG + OWN_STORES` 对称）。
  - 拆分 `org_authz_version` 与 `org_directory_version`（改店名/地址/经营资料不写全租户 `BLOCKED`、不失效鉴权缓存），`/directory` 支持增量同步，内网新增 `/scope` 范围谓词与 `/check` 逐操作返回，放宽 `X-Policy-Revision` 为配合 `POST /preview` 的可选头，并补齐工作区会话隔离、节点批量回显、角色持有人、`effective_status`、总部禁停、归档终态及 `iam_audit_log` 结构化列。
  - 扫码入企与审核（M3）与巡店切换（M4）解耦并单独后置；第一轮暂不落 `iam_join_code`、`iam_join_application` 两表及对应 10 个操作，沿用手机号定向邀请 + V2 授权。
- **验证**　通过自检脚本校验 44 操作、51 Schema、9 个文档示例 + 16 正例 + 33 反例、17 表清单、AC01–AC14 覆盖、表格列数、文档内链及 Ruby YAML 往返解析，`git diff --check` 通过。**未验项（环境限制）**：沙盒内未连接 Docker/PostgreSQL 16 执行 `schema.sql` 与 `check-schema.sql`，且系统 Python 缺少 `PyYAML`/`jsonschema`/`openapi-spec-validator` 未直接执行 `check-contract.py`；未修改运行代码或正式迁移。

## 2026-12-29 23:13（北京时间） · V2 门店经营资料统一由 IAM 维护

- **设计**　[需求 R01、R13](docs/platform-v2/01-requirements.md) 与 [数据库设计](docs/platform-v2/02-database.md)、[接口草案 3.0.0-draft.2](docs/platform-v2/03-contract.md)、开发卡和跨仓决策已同步。经营阶段、预计开业日期和实际开业日期归 IAM 门店基础信息。巡店只读同步，保留巡查发生时的阶段快照。
- **验证**　隔离 PostgreSQL 16 空库通过基线、增量 DDL 和约束样例，临时容器已退出。OpenAPI 通过 47 个操作、45 个 Schema、14 个正例及 25 个反例检查。未修改运行代码或正式迁移，未做应用联调。

## 2026-12-29 22:50（北京时间） · 公共底座 V2 详细设计稿

- **交付**　[需求与验收](docs/platform-v2/01-requirements.md)、[数据模型](docs/platform-v2/02-database.md)、[接口契约](docs/platform-v2/03-contract.md)、[开发卡](docs/platform-v2/04-delivery.md)。Q16 收费与 Q17 登录限制待确认。更新两仓入口，未更改现行接口、数据库迁移或业务代码。
- **验证**　临时隔离 PostgreSQL 16 通过空库基线、20 表增量 DDL 与约束样本，容器已移除。OpenAPI 3.1 校验通过，47 个操作、5 个正例和 15 个反例，14 组验收场景均有开发卡覆盖。原有文档契约测试 IAM 59 项、巡店 58 项通过。未运行应用、Flyway 升级、并发与双端联调。

## 2026-12-29 22:39（北京时间） · 明确文档阅读顺序

在 [AGENTS.md](AGENTS.md) 中规定按任务查阅当前文档，默认排除归档。已检查新增链接和文档格式，未运行应用测试。

## 2026-12-29 19:19（北京时间） · 精简重构文档入口

归档重构前的 286 条进度和旧版专项索引，保留 V2 进度与决策入口。已核对归档内容、链接目标和文档格式，未改动业务代码或运行应用测试。

## 2026-12-29 19:14（北京时间） · 公共底座 V2 评审决策

- **变更**　新增[跨仓设计决策](docs/iam-store-rbac/07-platform-v2-decisions.md)，明确按当前角色与节点按需取权、受影响员工强制重登、委派与扫码审核、门店历史和分段切换。当前联调数据不要求迁移。同步评估文档和索引，[Q16、Q17](docs/open-questions.md) 均待确认。
- **验证**　检查两仓新增链接、授权示例 JSON、表格列数、空白及 git diff --check。仅更新设计文档，未运行应用测试，未改动数据库、登录或授权行为。

## 2026-12-29 18:40（北京时间） · 复核账号额度与单端登录改动范围

- **记录**　在[开发问题与结论](docs/open-questions.md)将 Q16 收费口径标为待确认，Q17 记录取消同账号多设备并用的目标及登录端划分建议。新增[两仓改动复核](docs/iam-store-rbac/06-account-limits-review.md)，覆盖订阅、入企、授权、登录、切企、撤销、巡店消费及回归范围。
- **验证**　静态核对两仓代码，检查复核文档 23 个链接及行号、文档空白和 git diff --check。仅更新评估记录，未改变现行契约或运行行为，未运行应用测试。

---

以下为仍被引用的既有决策，涉及 V2 改动的部分见页首设计决策。

<a id="2026-12-24-企业邀请与业务双方式登录决策"></a>

## 2026-12-24 · 企业邀请与业务双方式登录决策

- **完成时间**　2026-12-24 20:00（北京时间）
- **开发内容与变更**　更新[需求设计文档 V1.5](docs/统一身份认证文档/统一身份认证与租户授权中心需求设计文档_V1.3.md) 的成员加入、账号凭证、登录、数据模型、建议接口和验收标准。新增 INV-01～05、LOGIN-01～05。以下决策覆盖原计划中直接添加普通成员、生成员工初始密码、不接短信和仅密码登录业务 Web 的约定。专用管理员初始化和微信小程序独立绑定保持不变。
- **企业邀请**　保留成员管理，将“添加成员”改为“邀请成员”，同步下线直接写入普通成员的接口。按手机号生成默认 7 天有效的链接，由管理员手动复制发送。本人确认后才创建或复用个人账号并加入企业。已有有效成员使用其他产品无需重邀，权限由各产品独立管理。邀请可指定目标产品，接受后优先进入受邀企业，产品未授权时保留企业成员关系。
- **登录与密码**　业务 Web 默认短信验证码，也可使用手机号与密码。新员工无初始密码，可自行设置，普通员工可短信找回。管理后台仅支持账号密码，短信或邀请核验会话不能直接进入。保留已有 IAM 账号、密码、成员关系和微信绑定。
- **依赖与实施顺序**　公司短信服务已订阅，接口文档待提供。先同步契约和迁移设计，用模拟短信完成登录、密码、邀请与页面联调。待接口文档提供后接入真实服务，完成端到端验收，再切换成员入口并停用旧接口。邀请通知不接短信发送。
- **实现与测试**　本轮仅确认需求和验收范围。未修改 plan.md、代码、数据库或接口契约。已核对文档规则、验收编号和链接，git diff --check 通过。功能尚未实施，未运行业务测试。

## 租户编码决策

- **完成时间**　2026-12-18 15:51（北京时间）
- **开发内容**　平台管理员创建租户时必填 `tenant_name` 和 `tenant_code`，与 `plan.md` 阶段 2.4 一致。系统仍生成 UUID、专用管理员用户名和初始密码。
- **规则**　前后端去掉编码首尾空白，限 2～20 位 ASCII 字母和数字，以字母开头，统一转小写。保留 `admin`、`system`、`platform`、`iam`、`root`。非法输入返回 400。编码全局唯一，创建后永久不可改，停用不释放。
- **创建流程**　只读预览 `{tenant_code}_admin`，失焦调用 `GET /api/admin/tenant-code-availability`。预查不占号。创建事务内复核编码和派生用户名，任一占用或对应唯一约束冲突均回滚并返回 409 RESOURCE_CONFLICT，提示管理员自行换码。
- **变更与实现范围**　更新需求、业务流程、接入指南、OpenAPI、文档引用及开发指引。落实管理端校验与预览函数、服务端归一化和 MyBatis 查重、PostgreSQL V1 空库基线约束。建租页面、预查 HTTP 入口、原子创建及冲突响应映射待业务阶段接入。未迁移存量库。
- **测试结果**　OpenAPI 规范校验、17 项契约测试、管理端 2 项测试、前端类型检查通过。`mvn -o -Pintegration verify` 通过 48 项常规测试和 56 项集成测试，覆盖保留编码、派生用户名冲突、事务内复查、停用不释放和并发抢占。尚未执行端到端建租测试。

## 客户端注册与业务登录决策

> **2026-12-24 补充**　[企业邀请与业务双方式登录决策](#2026-12-24-企业邀请与业务双方式登录决策)适用于业务 Web、管理入口及邀请加入。AC-01 的常规租户选择规则适用于两种业务 Web 登录方式。通过邀请进入目标产品时优先使用受邀企业，无法访问时不得自动切至其他企业。

- **记录完成时间**　2026-12-17 16:29（北京时间）
- **变更与状态**　明确客户端扩展表、微信绑定上下文和业务登录默认租户规则。在 `AGENTS.md` 增加开发指引。仅完成设计记录，功能待实现，业务测试未执行。

### 数据库与客户端注册

- **2026-12-24 决策**　所有业务产品均可登记一个或多个 `WEB`、`WECHAT_MINI` 客户端。每个客户端关联一个产品，IAM 根据登记确定产品。`FORM` 仅为首个接入样板。`plan.md` 已同步客户端登记、阶段 3.4、后续小程序接入及 AC-06，保留原有事务、授权和重放检查。

- **2026-12-23 决策**　取消所有客户端的独立启停，含 `iam-admin-web`。客户端只管理接入标识、类型、产品关联、回调及凭证配置。产品停用影响所有租户的该产品，订阅停用只影响指定租户的该产品，Web 和小程序共用这两层授权。管理入口不关联业务产品，仍按管理角色授权。项目处于初始开发阶段，已确认无存量业务客户端，无需额外处置关联会话。本条覆盖此前记录中的客户端启停规则。

- 2026-12-18 补充。业务登记请求禁止携带 `client_id`、`client_secret`，传入返回 400。IAM 独立生成 `cli_` 加去掉连字符的小写 UUID v4，由唯一索引保证不重复，通过 `client.client_id` 返回。替换配置及轮换均沿用原标识。仅系统引导器预置 `iam-admin-web`。
- WEB 登记和轮换时独立生成 32 字节安全随机值，使用无填充 Base64URL 编码。IAM 只存单向哈希，明文仅展示一次，由 BFF 保管。小程序不签发 IAM 客户端密钥。
- 保留 Spring Authorization Server 标准表结构。新增 `iam_client_metadata`，以 `registered_client_id` 为主键并引用 `oauth2_registered_client.id`，与客户端一对一关联。业务客户端通过 `product_id` 关联 `iam_product.id`，由服务端解析 `product_code`。记录 `client_type`，登记和列表中的客户端对象均不含 `status`。
- **2026-12-24 微信凭证决策**　平台管理员登记或替换小程序配置时经 HTTPS 提交 AppID 和只写的 wechat_app_secret。编辑仅显示“已配置”，替换须重新输入。IAM 使用独立于签名私钥的 IAM_WECHAT_KEK，以 AES-256-GCM、每次随机 12 字节 nonce 和 16 字节认证标签加密，附加认证数据绑定客户端标识、AppID 和密钥版本。数据库保存密文及版本，支持主密钥轮换。微信登录和手机号核验按需解密，解密失败返回 503，不调用微信。响应、日志和审计不得包含密钥或密文，审计记录操作人、时间和目标。新增或替换小程序无需调整服务端配置或重启。本条覆盖此前的配置引用与白名单方案。

### 微信登录与绑定（阶段 3.4）

- **2026-12-24 决策**　各 AppID 独立核验微信授权手机号。不同小程序核验到同一手机号时，分别绑定同一已有个人账号，后续在各自 AppID 下复用绑定。解绑仅删除所选身份。接入多个小程序无需绑定微信开放平台。`unionid` 仅作为后续可选扩展，当前忽略微信返回的该字段，不自动关联或合并账号。

- 小程序登录提交 `client_id` 和 `code`。IAM 核对客户端登记、类型和关联产品启用状态，使用注册的微信配置换取 openid。按 `(WECHAT_MINI, app_id, openid)` 查找绑定。产品由注册关系确定。
- 未绑定时沿用 409 和 5 分钟一次性 `binding_ticket`。Redis 中关联 `client_id`、`product_code`、`app_id`、`openid`。绑定接口只收凭证和 `phone_code`。签发前复核注册映射和授权，映射变化或失效时要求重新登录。首次绑定和已绑定登录共用以下租户规则。

### 业务登录与切换（阶段 3.3、3.4 及对应前端）

- 业务 Web 和小程序共用选择逻辑。按当前产品筛选启用、本人成员关系有效且订阅在有效期内的租户。无可用租户返回 403，仅一个时自动进入。平台管理和其他管理入口沿用原授权规则。
- 多个时优先进入上次使用的可用租户。首次按 `joined_at` 升序取第一个，同时间按 `tenant_id` 排序。历史租户失效时自动回退到第一个可用租户并提示。取消强制选租户页及对应的选租户凭证。
- IAM 在登录或切换成功后按 `(account_id, product_id)` 保存最近租户，同产品跨端共享。偏好仅用于排序，每次签发都要校验授权。
- 页面显示当前租户，多个可用租户时在个人信息页提供切换入口。切换前提醒未保存的修改。沿用原切换授权和会话隔离规则，成功后重新加载数据与权限，失败保留原上下文和偏好。

### 验收变更

- AC-01 中「≥2 租户选择」改为自动进入并支持登录后主动切换。覆盖 0、1、多个租户，首次稳定排序、记住上次选择、失效回退提示、跨端共享、跨产品偏好隔离、切换失败及租户间角色与数据隔离。
- AC-06 增加不同产品、不同 AppID 使用同一手机号分别首绑和再次登录。验证无目标产品有效订阅时不新增绑定、单独解绑不影响其他 AppID、按产品签发 `aud`、隔离最近租户和刷新令牌。保留错误客户端类型、绑定期间注册映射变化、凭证过期和重复使用测试。
- AC-03、AC-18 按产品和租户订阅分别验证两端停用范围，恢复后旧 AT、RT 仍无效。产品停用时普通刷新拒绝，归属匹配的已消费 RT 重放仍撤销对应 `sid`。
