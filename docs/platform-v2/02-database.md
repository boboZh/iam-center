# 公共底座 V2 · 数据库与一致性设计

[需求](01-requirements.md) · [接口](03-contract.md) · [DDL 草案](schema.sql) · [约束回归](check-schema.sql)

**适用范围**　PostgreSQL 16。以 IAM 已有账号、任职、产品、订阅、SSO、刷新会话、审计、guard 和 Outbox 为基础。第一轮（M1/M2/M4）新增 **17 张表**，主键沿用 UUID，时间点为 timestamptz，开业日期为 date，业务版本沿用 `iam_version`。SQL 只用于一次性空库验证，不放入 Flyway 扫描目录。现有迁移最高 V17，正式开发时按届时版本拆成增量迁移，不改已发脚本。M3 扫码入企两表（`iam_join_code`、`iam_join_application`）单独后置。Q16、Q17 待确认，无收费表、额度列或限制登录数量的唯一索引。

## 1. 关系与写入归属

~~~mermaid
erDiagram
    iam_account_tenant ||--o{ iam_member_node : "归属或管辖"
    iam_org_node ||--o{ iam_member_node : "目标节点"
    iam_org_node ||--o| iam_store : "同一 ID"
    iam_account_tenant ||--o{ iam_member_grant : "持有"
    iam_access_role ||--|{ iam_role_domain : "按产品拆分"
    iam_role_domain ||--o{ iam_role_permission : "能力"
    iam_permission ||--o{ iam_role_permission : "目录"
    iam_role_domain ||--o{ iam_member_grant : "按域授予"
    iam_member_grant ||--o{ iam_grant_node : "使用或分配"
    iam_org_node ||--o{ iam_grant_node : "范围节点"
    iam_role_domain ||--o{ iam_delegated_role : "可分配目标"
    iam_account_tenant ||--o{ iam_authz_state : "每产品一行"
~~~

| 表组 | 关键约束与取数路径 |
|---|---|
| `iam_org_state`、`iam_org_node`、`iam_store` | 每租户建状态行和一个总部，建租事务一并初始化。状态行分离 `org_authz_version`（结构授权版本）、`org_directory_version`（目录同步版本）和 `policy_revision`（结构预览基线）。节点表含 `directory_version` 与增量索引 `org_directory_delta`；禁止停用或归档总部，归档为终态且触发器拦截再次修改。门店编码去首尾空白且大小写不敏感唯一，地址与开业日期均允许置空。 |
| `iam_member_node` | 一条任职可同时有多条 `BELONG` 与 `MANAGE`，`MANAGE` 是所辖节点的唯一事实源。反向索引支持调区查人（查询须过滤已 `REMOVED` 任职）。仅存当前绑定，变更前后写审计。直接所属门店按 `STORE` 过滤，不从上级所属自动推导。 |
| `iam_permission_domain`、`iam_permission`、`iam_catalog_release` | 业务域 ID 等于真实产品 UUID。保留 `00000000-0000-0000-0000-000000000001` 为 IAM 公共管理域，只在权限域表登记，禁止业务产品占用。`DELEGATED` 类型权限仅限公共管理域。清单按域、版本留存，当前目录主键为域与码。公共域随部署初始化，其他发布方不可写。 |
| `iam_role_template`、`iam_template_permission` | 模板版本跟随发布清单，直接存储 `scope_type` 与可复用操作集。按租户首次启用产品时按 `(builtin_product_id, builtin_template_code)` 幂等实例化只读内置角色，不同产品同名模板互不冲突。模板升级显式比较差异，不静默改写自定义角色。 |
| `iam_access_role`、`iam_role_domain`、`iam_role_permission` | 自定义角色按租户内忽略大小写唯一命名；内置角色按 `(tenant_id, builtin_product_id, builtin_template_code)` 唯一。角色可有多个产品域，每域一种范围策略和一套权限。更新按角色 `revision` 比较，停用保留引用。清空域权限时仅删除 `iam_role_permission` 行、保留 `iam_role_domain` 以满足历史授权外键，且空权限域禁止新授。已有持有人的自定义角色禁止直接切换范围策略，复制新角色不带持有人。 |
| `iam_member_grant`、`iam_grant_node` | 同租户、任职、产品和角色最多一条未撤销授权；撤销写 `revoked_at`，再授生成新 ID。`iam_grant_node` 携带 `product_id` 复合外键，数据库层直接约束 `ASSIGN` 节点仅允许出现在 IAM 公共管理域授权。反向索引用于角色持有人与组织影响集查询。 |
| `iam_delegated_role` | 去掉 `capability` 与权限级委派表，仅登记公共管理角色可向他人分配（`ASSIGN`）的目标业务 `(target_role_id, product_id)`。数据库层禁止自指和再委派管理域角色。持有管理角色的具体成员另以管理域授权上的 `ASSIGN` 节点限制可分配范围。 |
| `iam_authz_state` | 每租户、任职、域保留当前 `authz_version` 和 `reauth_floor`，最后一项授权撤销后也不删。首次授予、首次产生基础访问或首次签发按统一锁序创建该行，无行不能视为已授权。 |
| `iam_command_result` | 关键创建类写命令的幂等回执。`principal` 区分使用者及租户，`operation` 含目标路径，`request_key` 为请求 UUID；摘要包含规范请求体与前置版本号。默认保留 24 小时，按 `command_age` 索引定期清理。 |

### 门店经营资料与审计扩展

| `iam_store` 列 | 类型与约束 | 含义 |
|---|---|---|
| `lifecycle_stage` | text，非空，无默认值 | `PREPARING` 筹备期、`RAMP_UP` 爬坡期、`REGULAR` 正常运营期 |
| `planned_opening_date` | date，可空 | 预计开业日期，保留计划值 |
| `actual_opening_date` | date，可空 | 实际开业日期，与预计日期无先后约束 |

两列日期使用门店当地自然日，不换算时区。仅修改门店名称、编码、地址、经营阶段或两项开业日期时，在同一事务更新 `iam_org_node.revision`、`iam_org_node.directory_version`、`iam_org_state.org_directory_version` 和变更前后审计；**不递增 `org_authz_version`、`policy_revision`、`authz_version` 或 `reauth_floor`，不写 `BLOCKED` 保护态**。

`iam_audit_log` 新增 `before_state`、`after_state`、`affected_summary` 三个 `jsonb` 列，承接 R14 的变更前后结构化摘要与受影响对象记录（严禁写入验证码、明文令牌或完整手机号）。

### 应用事务还要保证的约束

- **组织树**：结构写入（建节点、调区、启停/归档）先锁该租户 `iam_org_state`，再用新语句读当前树。禁止迁走、停用或归档总部，禁止跨租调区、移入失效分支或把子节点放入门店，禁止修改已 `ARCHIVED` 节点或门店。单次仅建或移动一个节点。节点类型、ID 和租户不可变，`STORE` 节点与 `iam_store` 同事务创建。停用祖先时按祖先链动态计算 `effective_status`，不批量覆盖后代原值。
- **模板实例化**　巡店内置执行总监（`DIRECTOR`）在 `iam_role_template` 和对应 `iam_role_domain` 均为 `ORG_SUBTREE`。督导同策略，操作集按各自模板分别写入。按任职、租户、角色和产品域授权，不复制其他产品的授权。空 `use_node_ids` 不写 `USE` 行，也不展开存储当前门店清单。查询时按下述规则计算，缺少有效 `MANAGE` 时范围为空。
- **对称范围求值**：查询先按租户隔离，再由所选视角与授权求交。
  - `TENANT`：无需 `USE` 节点。
  - `ORG_SUBTREE`：**`USE` 留空默认继承本人全部 `iam_member_node(MANAGE)` 节点及下级**；`USE` 非空时作为收窄根集，且每个节点必须落于本人 `MANAGE` 子树内。调岗修改 `MANAGE` 时，留空 `USE` 的授权自动跟随新管辖区一次生效；仅当某条授权显式收窄的节点已不在新 `MANAGE` 子树内时拒绝并提示先调整该授权。
  - `OWN_STORES`：**`USE` 留空默认继承本人全部 `iam_member_node(BELONG)` 门店**；`USE` 非空时取交集。
  - `ASSIGNED_STORES`：`USE` 至少包含 1 家门店。
  - `SELF`：从任职限制开始，涉及门店时以直接所属店与可选 `USE` 限制求交。空交集为零权限。
  - `ASSIGN`：仅用于 IAM 管理域授权；非 `TENANT` 策略的管理域授权须显式配置根节点或门店，且禁止分配 `TENANT` 范围业务角色（即使选中总部节点亦不可推导）。管理域策略为 `TENANT` 的全企业受托人 `assign_node_ids` 可留空表示全企业，并可分配 `assignable_roles` 白名单内的 `TENANT` 范围业务角色；`PUT /roles/{id}/delegation` 同步拦截非 `TENANT` 策略管理角色配置 `TENANT` 目标角色。
- **候选查询与复验**　`candidate_scope` 只在本次请求生效，不写入角色或人员授权。按租户、产品和任职筛选有效授权。`EXCLUDE_SELF` 先剔除 `scope_type=SELF` 的授权行。按单个 `grant_id` 检查全部操作及全部目标门店，合格后再按 `membership_id` 去重、排序、分页。不可先把同一人的多份授权合并。
- **本人范围**　`ALLOW_SELF` 下检查 `SELF` 授权时，只取本次任职直接 `BELONG` 的门店，不展开部门或 `MANAGE`。`USE` 留空保留直接所属店，非空与其取交集。涉及门店的请求须覆盖全部目标，空交集不得放行。具体任务写入后按当前责任字段核本人关系，不用旧任职、账号或候选快照替代。
- **角色与委派边界**：仅有效个人任职可持有业务授权和受委派管理授权（排除 `TENANT_ADMIN` 专用账号）。角色创建、编辑、域权限、状态变更、角色全企持有人查询与委派配置仅限企业专用管理员。停订或到期订阅下禁止新增授权与写入新配置，但允许撤销存量授权或停用角色。受托人变更成员归属或授权前，同时核验原对象可见性、差集、目标产品与 `USE`/`ASSIGN` 范围，不得自授或修改本人。
- **离企联动与旧表退役**：V1 成员正式移除（`REMOVED`）事务须同步撤销该任职名下全部有效 `iam_member_grant`（置 `revoked_at=now()`），递增对应 `iam_authz_state` 的 `authz_version` 和 `reauth_floor`；`iam_member_node` 保留只读历史但所有组织影响集查询必须过滤 `iam_account_tenant.status <> 'REMOVED'`。原 `iam_product_admin`、`roster_version` 及巡店本地授权表仅留旧环境对照，V2 新环境不读不写。
- **M3 后置说明**：扫码入企两表（`iam_join_code`、`iam_join_application`）在 M4 巡店切换稳定后另行迁移上线；届时将落实“提交申请再建账号、码过期/撤销仅阻新提交不废止已提交待审申请、与定向邀请共享 `membership_one_current` 互斥”的修订约束。

## 2. 版本、会话与强制重登

| 状态 | 粒度 | 变化规则 |
|---|---|---|
| `org_authz_version` | 租户 | 仅组织结构变更（建节点、调区、启停、归档）递增；受 guard/`BLOCKED` 保护 |
| `org_directory_version` | 租户 | 所有组织结构与门店展示/经营资料变更均递增；用于 `/directory` 增量同步，**不写 `BLOCKED`** |
| `policy_revision` | 租户 | 组织结构、归属/管辖、角色、委派或授权策略变更递增；仅用于 `POST /preview` 确认高影响变更基线，不阻断无关单对象并发写 |
| `authz_version` | 任职 × 域 | 管理员调岗、改归属/管辖、授撤角色、改角色权限/状态或改委派时递增；调区按前后范围实际差异定位受影响人 |
| `authn_seq` / `reauth_floor` | 认证事件 / 任职 × 域 | 仅在主动认证验明本人时从 `iam_authn_order` 取号。重登变更取新门槛，要求 `authn_seq > reauth_floor` |
| `context_version` | 业务/工作区会话 | 当前已选角色、授权或视角变化时递增，同视角幂等请求不变 |

**JWT 与统一回源（不新增 `iam:session:authz:S`）**：V2 为全新环境且不兼容旧会话，业务访问令牌直接新增 **`authz_version`** 声明（与现有 `account_token_version`、`tenant_version`、`membership_version`、`entitlement_version` 保持一致），签发时锁定为 `iam_refresh_session.authz_version`，整个 `sid` 生命周期内只读不变。不再单独维护第 8 个 Redis 键 `iam:session:authz:S`，也不再拆分两套回源接口。

1. **认证序号与重登边界**：`iam_sso_session` 与 `iam_refresh_session` 记录 `authn_seq`。授权码服务端属性保存原始 `authn_seq`、`membership_id` 与 `authz_version`。刷新、切企、静默 SSO 复用、邀请接续一律不得刷新 `authn_seq`。
   - **多租户 `/oauth2/authorize` 规则**：若员工首选租户（上次使用或唯一可用租户）命中 `authn_seq <= reauth_floor`，IAM 必须拦截静默签发并引导 Portal 主动重新认证（不得静默回退到其他未改权租户）；重新认证成功后轮换新建 `iam_sso_session` 并作废旧 Cookie。
   - **小程序重登边界**：微信主动登录完成身份验证后取新 `authn_seq`；小程序客户端收到 `401 REAUTH_REQUIRED` 时须清空视图并弹窗提示用户手动点击重新登录，严禁静默调用 `wx.login()` 自动换票。
2. **受委派个人工作区会话**：`TENANT_ADMIN` 沿用现有管理 BFF 密码登录与 `iam_refresh_session(audience='IAM_ADMIN')`。`DELEGATE` 个人通过 Portal 本人认证（短信或密码）获得 `iam_sso_session`，由同源工作区 BFF 在 Redis 建立服务端工作区会话（独立 Cookie `__Host-iam-workspace`，绑定 `account_id`、`sso_session_hash`、`authn_seq`、已选 `tenant_id`/`membership_id`/`role_id`/`grant_id`、`authz_version`、`context_version`，期限不超过底层 SSO 期限），**不放开 `iam_refresh_session` 的 `IAM_ADMIN` 专用账号限制**。每次管理请求校验底层 `iam_sso_session`、账号/租户/任职状态及 `iam:authz:{T}:{M}:{IAM_DOMAIN}`，管理授权或委派变更后立即返回 `401 REAUTH_REQUIRED` 且不影响业务产品会话。
3. **锁序、缓存键与 Guard 协议**：
   - 新增两个受保护 Redis 状态键：`iam:org:authz:{tenant}`（仅结构变更使用 guard/`BLOCKED`/Outbox）、`iam:authz:{tenant}:{membership}:{product}`（改权使用 guard/`BLOCKED`/Outbox）；另增一个非阻塞同步提示键 `iam:org:dir:{tenant}`（事务提交后按单调版本异步更新，不设 `BLOCKED`）。
   - 变更锁序沿用 `AuthStateTransactions` 字典序键锁：账号 UUID → 租户 → 产品/订阅 → `iam_org_state` → 任职 → 授权 → 活跃会话 `sid`。取得锁后复核版本与影响集，扩大则中止并释放 guard。
   - **高扇出控制**：单次共享角色编辑或大区调区影响人数超过单事务锁阈值（初定 500 人，联调实测校准）时，先将对应角色/租户结构置于受保护态并按 `membership_id` 排序分批（如每批 200 人）落库更新 `iam_authz_state`、撤销 `sid` 与写 Outbox，避免单事务长锁雪崩；产品目录发布 `PUT /catalog` 退役权限时仅将目录项置 `RETIRED` 并递增目录版本（运行期鉴权按目录实时拒绝已退役码），不跨全平台租户同步锁人。
4. **在途写入**：业务写入前最后一次远端校验放在加业务锁之前，锁内比较本地会话、组织副本 `org_authz_version`、源店集和资源 `revision`。已越过远端核验点落库的在途写入按请求 ID、旧任职和版本审计补交接。

## 3. 巡店数据库的目标变化

| 对象 | 设计变更 | 一致性检查 |
|---|---|---|
| `org_nodes` / `stores` | 将原两级 `regions` 升级为通用只读组织副本表 `org_nodes`（主键 `(tenant_id, id)`，保留 `parent_id`、`kind`、`name`、`status`、`effective_status`、`directory_version`）与 `stores`（主键 `(tenant_id, store_id)`，同步 `store_code`、`address`、`lifecycle_stage`、`planned_opening_date`、`actual_opening_date` 含置空）。默认人、巡店频次等业务扩展保留在巡店自有列，同步不覆盖。 | 首次全量按页同步并记录 `org_authz_version` 与 `org_directory_version`；日常凭 `since_directory_version` 增量拉取变更行，同一事务提交并推进本地版本。列表查询凭 IAM `/scope` 范围谓词在同 `org_authz_version` 副本上一次 SQL 过滤。 |
| `role_sessions` | 保留会话引用、任职、`context_version`、`closed_at` 及最近一次上下文写入的 `last_idempotency_key`/`digest`。`role_id`、`grant_id` 改为 IAM 引用，增加 `view_kind`、`node_id`、`org_authz_version`、`authz_version`。 | 唯一键沿用租户、`client_id`、`session_ref`。远端 ID 无跨库外键。先拆本地角色/授权外键与查询，再停旧写入。 |
| 记事、巡查、行动项、审计 | 保留本地 ID、门店 ID、责任任职及证据。需追溯记录保存发生时的店名、编码、组织路径、记录时间。 | 巡查保留发生时的经营阶段快照。调区、更名与经营资料变更不回写历史。新查询按当前组织过滤，跨店操作加载全部来源。 |
| AI 任务、候选与消息 | 作业记录保留发起任职、原角色/授权引用、来源店和业务版本。 | 写回、派入、发送前按原授权或目标资格重核。保留离职本地停用与交接，不能重选其他角色代办。 |

无组织副本的产品（如后续轻量化业务）可直接使用内网 `/check`、`/filter` 和 `/stores/batch`（含 `ancestor_path` 回显），不强求建本地副本。

## 4. 可重复验证

在一次性空库依次执行 [现有空库基线](../iam-v1.sql)、[V2 DDL](schema.sql) 和 [约束验证](check-schema.sql)。基线文件已含产品 Web 入口字段，勿重复执行 V17。示例在本目录运行，`V2_TEST_DSN` 必须指向独立空库。

~~~sh
psql -X -v ON_ERROR_STOP=1 "$V2_TEST_DSN" -f ../iam-v1.sql -f schema.sql -f check-schema.sql
~~~

约束验证最后回滚样本数据，DDL 仍留在测试库。覆盖总部不可停用、门店编码大小写不敏感去重、归档终态不可改、经营阶段与开业日期/地址清空、跨租挂载、循环、门店叶子、禁止删除、多产品同名内置模板隔离、业务授权禁止 `ASSIGN` 节点、禁止再委派管理域角色、授权唯一与再授及重登序号验证。事务并发、应用层鉴权、缓存和正式 Flyway 链需后续集成测试。
