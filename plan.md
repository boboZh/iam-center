# 统一身份认证与租户授权中心（iam-center）V1 开发实施计划

> **基线文档**：[统一身份认证与租户授权中心需求设计文档（V1.4 定基稿）](docs/统一身份认证文档/统一身份认证与租户授权中心需求设计文档_V1.3.md) · **POC 验证基线**：`iam-poc`（2026-12-15 验证通过）
> **适用仓库**：`iam-center`
> **职责分工**　IAM 负责统一身份、租户及成员关系、租户产品订阅和 IAM 自身的管理权限。业务系统决定成员能否进入本产品、能执行哪些操作、能访问哪些数据。
>
> **2026-12-17 评审更新**　按本次确认收窄需求 §4.2 的强制改密范围（见 §1.3）。原 16 项验收保留，新增 5 项。AC-20、AC-22 仍待讨论。标为“建议”的实现细节供阶段 0 评审。
>
> **2026-12-24 小程序接入范围**　所有业务产品均可接入微信小程序，智能填报（`FORM`）是首个联调样板。不同 AppID 独立核验手机号，可分别绑定同一已有个人账号。`unionid` 自动关联仅作后续可选扩展。详见[业务登录决策](roadmap.md#客户端注册与业务登录决策)、任务 3.4 和 AC-06。

---

## 1. 范围基线与开发红线

### 1.1 V1 交付范围

- **全局账号与凭证中心**：
  - `PLATFORM` / `TENANT_ADMIN` / `PERSONAL` 三类账号；`iam_account.platform_role` 承载平台级管理角色，`iam_account_tenant.iam_role` 承载租户内管理角色（管理权限严格按 IAM 角色判定）。
  - 密码采用 Argon2id/bcrypt 哈希存储。所有用户可凭旧密码自助改密。强制改密只适用于平台管理员和租户管理员，具体规则见 §1.3。改密或重置完成后递增 `account_token_version`，撤销全部 Refresh 会话及 Web SSO 会话。
  - 微信外部身份绑定（`iam_external_identity`）按 `(provider, app_id, openid)` 关联全局账号。同一小程序内，一个账号只能绑定一个微信号。冲突返回 `409 IDENTITY_CONFLICT`。管理员解绑只删除指定身份，其他 AppID 的绑定不受影响。
- **租户与成员生命周期**：
  - 平台管理员手填租户名称和编码，原子创建租户（含初始专用管理员 `{tenant_code}_admin`、`must_change_password=true`）、平台管理员极简更正 `tenant_name`（`tenant_code` 永久不可变）、租户停用/启用。
  - 成员按手机号添加：已有个人账号直接复用（严禁重置密码）；新手机号直接创建有效个人账号（`status=ACTIVE`、`must_change_password=false`）并生成**单账号独立强随机初始密码**（一次性展示，PC 端与微信小程序立即可用，不再建设“待激活”复杂状态机）。
  - 支持 `member_name` 租户内称呼、成员禁用/恢复/软删除（重加已软删除成员走恢复更新并递增 `membership_version`）、租户管理员角色管理；硬性约束 `TENANT_ADMIN` 仅绑定单一租户且仅可访问 `IAM_ADMIN`。
- **产品目录与订阅授权**　产品全局停用影响所有租户的该产品，订阅停用只影响指定租户的该产品。Web 和微信小程序共用产品状态、订阅状态及订阅时间窗，不提供客户端独立启停。管理入口 `iam-admin-web` 无需业务产品或订阅。
- **统一认证与会话安全（直接沿用** `iam-poc` **验证定型的 SAS 路线）**：
  - **Web SSO**：正式采用 **Spring Authorization Server（SAS）+ Web BFF 机密客户端 + OIDC/OAuth2 Authorization Code + PKCE（S256）** + `state`/`nonce` + 精确 `redirect_uri` 白名单；公共管理平台登录支持 **用户名或手机号 + 密码**（具名管理员直接用本人手机号登录，无需另设全局用户名）。
  - **登录后的租户选择**　按 §1.3 分别处理平台管理、租户管理和业务产品。仅业务产品要求产品启用和有效订阅。
  - **微信小程序登录**　服务端通过 `wx.login()` 的临时 `code` 换取 `openid`。每个 AppID 首次绑定时分别通过微信一键授权手机号匹配已有个人账号，后续登录按 `app_id + openid` 复用绑定。两种情况均按 §1.3 校验可用租户后签发双 Token。
  - **Token 与会话**：RS256 JWT + JWKS 多密钥在线平滑轮换、4 层版本号 + `sid` 会话状态校验、Refresh Token 哈希存储/原子轮换/重放吊销整条 `sid`、经 BFF 的多租户切换（新会话不突破原绝对寿命上限）、单会话与全局退出（同步清理/撤销 Web SSO 会话）。
- **跨系统轻协同接口**：面向业务后端的 `/internal/iam/auth-state`、`/internal/iam/tenants/{tenant_id}/members`（分页检索，仅有效成员，禁手机号任意子串模糊匹配）、`/internal/iam/tenants/{tenant_id}/members/batch`（批量回填，须含已停用/软删除历史成员以保障 AC-10）。
- **前端应用与首个业务样板**：
  - Auth Portal（统一登录、改密、多租户选择、OAuth2 授权回跳）与公共管理平台前端（平台管理 + 租户管理，与 Auth Portal 隔离部署边界）。
  - 《IAM 跨语言接入规范》+ 首个接入样板（**智能填报系统，NestJS 后端兼任 Web BFF 并承载 AI 能力**）联调与跨语言黑盒安全验收。

### 1.2 V1 明确非目标（开发红线）

1. **不建设**跨业务系统统一 RBAC、菜单、数据权限，也不建设统一部门/门店/岗位主数据。
2. **不向** `iam_account` **写入**任何业务扩展字段（如收银 PIN、督导片区、培训学分）。
3. **不建设**基于 MQ/CDC 或定时任务的全量用户表双边同步机制。
4. **不开发、不开放** `POST /internal/iam/tenants/{tenant_id}/members/find-or-create`（业务端代理建号留作 V2+ 扩展）。
5. **不接入短信验证码通道**（不做短信登录、短信绑定、短信找回密码）；仅预留 `PhoneVerifyProvider` 策略扩展口，V1 仅实现 `WECHAT_PHONE_CODE`。
6. **V1 前期不建设跨语言通用业务 SDK（**`iam-client-sdk`**）**：多业务系统技术栈异构（如 IAM 为 Java、智能填报为 NestJS），前期复用率未验证，以《IAM 跨语言接入规范》+ 首个业务样板参考 + 黑盒安全验收脚本替代；待同语言接入方达到 2~3 个后再按需抽包。
7. **不引入**微服务拆分、Kubernetes 与过度拆分的 11 模块 Maven 聚合工程；V1 采用单模块清晰分包的模块化单体 + Docker Compose + Nginx 标准 SaaS 部署。
8. **不建设** POS 快捷登录/设备管理、成员邀请审核流、成员级集中产品授权、手机号变更、租户独立子域名、在线支付/自动续费及私有化专项交付。
9. **多小程序接入不依赖微信开放平台**。V1 忽略微信返回的 `unionid`，不据此自动关联或合并账号。跨小程序自动关联不纳入本期开发、联调或验收。

### 1.3 登录身份与租户范围

公共管理平台共用一个登录框，输入用户名或手机号及密码。IAM 验证账号有效和密码正确后，再按目标入口确定授权范围。**有效成员**指该账号在目标租户的 `iam_account_tenant` 记录存在、`status=ACTIVE` 且 `removed_at IS NULL`。租户管理员还须在该租户具备管理角色。

| 入口 | IAM 签发条件 | 租户选择 | Access Token 的 `aud` |
| --- | --- | --- | --- |
| 平台管理 | 具有有效 `platform_role` | 无需租户、成员关系或产品订阅 | `["IAM_ADMIN"]` |
| 租户管理 | 租户启用、成员有效，且该关系具有管理员 `iam_role` | 仅列可管理的租户，无需产品订阅 | `["IAM_ADMIN"]` |
| 业务产品 | 客户端登记与类型匹配、产品启用、租户启用、成员有效、目标产品订阅有效，排除专用 `TENANT_ADMIN` | 仅列满足条件的租户 | 如 `["FORM"]` |

后两类入口无可用租户时拒绝（`403`），仅一个时自动进入。多个候选时，租户管理由本人选择并由服务端复核，业务 Web 和小程序按[业务登录决策](roadmap.md#客户端注册与业务登录决策)自动进入可用租户，登录后可切换。平台管理不执行候选租户数量判断。具名管理员可以使用个人手机号登录，管理权限取决于角色。

**账号密码策略**　建号、首次引导、自助或强制改密、平台重置均按目标账号类型校验新密码。只允许四类 ASCII 字符，即大写字母、小写字母、数字和指定符号 `!@#$%^&*()-_=+`。空白、控制字符（含 U+0000）、中文、Emoji 及其他未列出的字符均拒绝。长度上下限均包含在内。

| 账号类型 | 长度 | 最少字符类别 | 初始密码来源 | 首次登录强制改密 |
| --- | --- | --- | --- | --- |
| PERSONAL | 8～32 位 | 3 类 | 每个新账号独立生成强随机密码 | 否 |
| TENANT_ADMIN | 12～32 位 | 3 类 | 每个新账号独立生成强随机密码 | 是 |
| PLATFORM | 16～32 位 | 4 类 | 首次引导由环境变量配置 | 是 |

登录和改密时核验旧密码沿用原有兼容规则，不对已有密码追溯应用新策略。新建个人账号或租户专用管理员时，事务提交成功后一次性展示初始凭证，支持一键复制账号及密码。复用账号或恢复成员关系时保留原密码，不返回凭证，也不显示复制按钮。

**密码与微信**　初始平台管理员及租户专用管理员首次登录、管理员密码重置后，要求本人在 Web 完成改密。普通用户初始建号或重置后均为 `must_change_password=false`。重置时按目标账号的管理角色判断，授予角色本身不触发改密。微信登录不承担密码重置和强制改密流程。密码变更使旧会话失效，保留已有微信身份绑定。关于兼具管理角色的个人账号，见 §5 的待讨论项。

---

## 2. 技术栈与目标目录规划

基于现有仓库根目录结构（`docs/`、`server/`、`web/`），吸取 POC 演进建议，后端 V1 先采用**单 Maven 工程 + 清晰领域分包**（配合 ArchUnit 单元测试守护包间单向依赖，避免早期多模块循环依赖泥潭）；前端将 Auth Portal 与公共管理平台拆分为独立构建入口与部署 Origin，保护核心 SSO Cookie 安全域：

```text
iam-center/
├── plan.md                             # 本文档：V1 开发实施计划
├── docs/                               # 需求文档、ADR、OpenAPI 3 契约、《IAM 跨语言接入规范》
├── deploy/                             # Docker Compose、Nginx(分离 Portal/Admin Origin)、Redis ACL 模板
├── server/                             # Java 21 + Spring Boot 3.4.x + SAS 单模块清晰分包后端
│   ├── pom.xml                         # Spring Boot 3.4.x / SAS / MyBatis / Flyway / Testcontainers / ArchUnit
│   └── src/main/
│       ├── java/com/iam/
│       │   ├── common/                 # 统一响应、稳定业务错误码、异常、输入归一化、日志脱敏、Clock 抽象
│       │   ├── infrastructure/         # MyBatis、Redis Lua 封装、细粒度锁、Outbox 补偿、微信 HTTP 客户端
│       │   ├── identity/               # Account(含 platform_role)、密码哈希、ExternalIdentity、PhoneVerifyProvider
│       │   ├── tenant/                 # Tenant、Membership、内部成员检索/批量查询服务
│       │   ├── product/                # Product 目录、TenantSubscription 订阅与时间窗口管理
│       │   ├── client/                 # SAS RegisteredClient 持久化封装、redirect_uri 精确白名单
│       │   ├── token/                  # JWK 持久化密钥轮换、JWT Customizer、RefreshSession/RT 轮换重放、AuthStateService
│       │   ├── auth/                   # 登录、自助/强制改密、SAS 租户授权流、SSO 会话、租户切换、微信登录、登出
│       │   ├── audit/                  # 独立事务(REQUIRES_NEW)安全审计采集与查询
│       │   └── admin/                  # 平台管理与租户管理 REST API（IAM_ADMIN 角色鉴权）
│       │       └── bff/                # 建议在此实现管理端 OIDC 机密客户端，与 IAM 同一 Java 应用
│       └── resources/
│           ├── application.yml
│           └── db/migration/           # Flyway SQL 迁移脚本（承接并扩展 iam-poc V1–V6 契约）
└── web/                                # Vue 3 + TypeScript + Vite 前端工程（支持双入口独立构建/部署）
    ├── apps/
    │   ├── portal/                     # Auth Portal：统一登录、改密、多租户选择、OAuth2 授权回跳（独立 SSO Origin）
    │   └── admin/                      # 公共管理平台 Vue 页面，通过同源管理端 BFF 接入 Portal
    └── packages/shared/                # 通用错误码映射、表单校验与基础 UI 组件
```

> **业务端技术栈对齐**　首个接入业务系统**智能填报系统**采用 **NestJS**（后端同时承担 Web 端 BFF 机密客户端及 AI 能力，不引入 Python FastAPI），按《IAM 跨语言接入规范》使用 `jose` + `ioredis` 在业务仓库内直接实现 `IamAuthGuard`、BFF 路由及本地档案映射。

---

## 3. 分阶段开发实施计划

### 阶段 0：契约冻结与剩余外部核验（承接 POC 结论）

> **POC 已关闭事项**：`iam-poc` 已完成 SAS 协议引擎、BFF 机密客户端 + PKCE S256、4 层版本号 + `sid` 精准失效、Redis 只读 ACL、Lua 原子脚本 + `iam_auth_state_guard` + Outbox 补偿与 Fail-Closed（`503`）的功能验证，V1 直接沿用该技术路线，**不再重复做基础技术 POC**。

**目标**　核验微信接入条件，冻结跨语言接口契约与 IAM 数据库设计。各业务系统均在开发中，目前没有需要迁移的存量账号。V1 从公共管理平台录入首批用户，不依赖其他系统的用户表设计。

- [x] **0.1 微信小程序主体与手机号能力核验**
  - 核验智能填报小程序的主体认证、AppID 与 AppSecret 配置，以及 `getPhoneNumber` 服务端接口权限和调用额度。（调用额度：开发期间暂时使用免费额度，等实际使用达到阈值进行充值）
- [x] **0.2 三份核心契约冻结**
  - `docs/openapi-v1.yaml`：冻结公开认证 API、改密/登出/微信绑定/多租户确认 API、管理端 API、内部协同 API（`/internal/iam/auth-state`、`/members`、`/members/batch`）及稳定错误码表。
  - `docs/iam-cross-language-integration-guide.md`（**《IAM 跨语言接入规范》**）冻结 Access Token 必校声明（`aud` 为单元素字符串数组）、Redis 5 类 Key 的 JSON Schema（含 `startsAt`/`expiresAt`、Unix 秒）、版本与时间窗口比对伪代码、内部回源 API 协议、错误码映射表、Web BFF Cookie/CSRF 要求与黑盒验收用例。
  - 冻结 PostgreSQL 正式物理 DDL 草案（在 POC Flyway 基线上补齐 SAS 持久化表、`platform_role`、双唯一外部身份约束、审计与密钥表）。

**阶段 0 交付物**：ADR（SAS/BFF/跨语言契约决策）、冻结版 `openapi-v1.yaml`、《IAM 跨语言接入规范》、正式 DDL 草案。

---

### 阶段 1：基础工程、工程规范与部署基座

**目标**：建立可运行的前后端骨架、测试基座与安全工程纪律（统一时钟、独立事务审计基座、脱敏、容器化环境）。

- [x] **1.1 后端基础骨架（**`server/`**）**
  - 初始化单模块分包 Maven 工程（Java 21 LTS + Spring Boot 3.4.x + SAS + MyBatis + PostgreSQL + Flyway + Spring Data Redis + Springdoc OpenAPI 3 + Actuator/Micrometer）。
  - 落地 `common/`：统一响应体、与 POC 验证报告对齐的稳定错误码枚举、全局异常处理器、输入归一化工具（`username` 小写归一化且禁纯 11 位数字、`tenant_code` 去首尾空白后校验 2～20 位 ASCII 字母或数字且字母开头，转小写后拒绝保留编码 `admin`、`system`、`platform`、`iam`、`root`、`phone` 标准化）、日志脱敏器（严禁输出密码、完整 JWT、RT、授权码、客户端密钥、微信凭证）。
  - 业务客户端的公开标识由 IAM 分配，管理端固定使用 `iam-admin-web`。配置模板区分公开标识和仅供 BFF 使用的密钥，生成规则见任务 2.5。
  - **强制工程纪律**：全项目统一注入 `java.time.Clock` Bean（禁止裸调 `Instant.now()` / `LocalDateTime.now()`），支撑阶段 5 时钟推进自动化测试；配置 ArchUnit 规则守护领域包边界。
- [x] **1.2 容器与安全部署模板（**`deploy/`**）**
  - 编写 `docker-compose.yml`：PostgreSQL 16、Redis 7（挂载 `users.acl`，按产品划分独立只读 ACL 账号如 `form_auth_reader`，仅开放 `GET`/`MGET` 5 类授权状态 Key 且订阅键限定 `*:FORM`，严禁写/Lua/管理命令）、Nginx（配置分离的 Auth Portal 与 Admin Origin 及 TLS/反向代理模板）。
  - 所有敏感配置外置（DB、Redis、JWK 主加密密钥 KEK、微信 AppSecret、内部服务认证密钥），仓库零密钥。
- [x] **1.3 前端双入口骨架（**`web/`**）**
  - 初始化 Vue 3 + TypeScript + Vite 工作区，分离 `apps/portal`（登录/改密/选租户/OAuth 回跳）与 `apps/admin`（公共管理平台）构建配置与环境变量。
- [x] **1.4 测试基座与 CI**
  - 搭建 JUnit 5 + Spring Boot Test + Testcontainers（真实 PostgreSQL 16 + Redis 7 容器基类），接入健康检查与 CI 流水线。

**阶段 1 交付物**：可启动的 `server/` 与双入口 `web/` 骨架、Flyway 迁移入口、Docker Compose + Redis ACL 环境、CI 构建通过。

---

### 阶段 2：核心域模型、管理能力与内部成员协同接口

**目标**：完成正式数据库 Schema、核心领域服务、独立事务安全审计、生产级状态同步底座（修复 POC 源码隐患）、公共管理 API 与内部成员检索/批量查询 API。

- [ ] **2.1 数据库迁移脚本（Flyway）**
  - `V1__init_core_tables.sql`：
    - `iam_account` 使用 UUID 主键。`username`（小写归一化唯一索引，禁纯 11 位数字）、`phone`（标准化唯一索引）按类型可空，CHECK 至少一个非空。`password_hash TEXT NOT NULL` 保存含盐强哈希。其余字段为 `display_name`、`account_type`、`platform_role`（可空）、`must_change_password`、`status`、`account_token_version`、`created_at`、`updated_at`。
    - `iam_tenant`：UUID PK；`tenant_code varchar(20) NOT NULL UNIQUE`，匹配 `^[a-z][a-z0-9]{1,19}$` 且排除保留编码，触发器禁止修改，停用不释放；`tenant_name`、`status`、`tenant_version`、`created_at`、`updated_at`。
    - `iam_account_tenant`：UUID PK；`UNIQUE(account_id, tenant_id)`；`member_name`、`status`、`iam_role`、`membership_version`、`joined_at`、`removed_at`。
    - `iam_product`：UUID PK；`product_code` UNIQUE；`product_name`、`status`。
    - `iam_tenant_subscription`：UUID PK；`UNIQUE(tenant_id, product_id)`；`status`、`entitlement_version`、`starts_at`、`expires_at`。
    - `iam_external_identity` 使用 UUID 主键。保留 `UNIQUE(provider, app_id, openid)` 和 `UNIQUE(provider, app_id, account_id)` 两个唯一约束。其余字段为 `account_id`、`unionid`、`created_at`、`updated_at`。`unionid` 允许为 `NULL`，V1 仅预留该列，不建专用索引。
    - SAS 持久化标准表：`oauth2_registered_client`（保留内部主键 `id`，为 `client_id` 建立唯一索引 `sas_client_identifier`）与 `oauth2_authorization`（持久化一次性授权码、PKCE、`tenant_id`、`sid`、`nonce` 等上下文，消除进程内限制与重复 Ticket 表）。
    - `iam_client_metadata.registered_client_id` 作为主键引用 `oauth2_registered_client.id`。记录 `client_type` 和适用的微信配置，业务客户端通过 `product_id` 关联产品并解析 `product_code`。历史 V1 的客户端状态列由后续迁移移除。
    - `iam_refresh_session`：`session_id` PK、`account_id`、`tenant_id`、`client_id`、`client_type`、`audience`、`status`、`created_at`、`last_refresh_at`、`idle_expires_at`、`absolute_expires_at`、`revoked_at`、`revoke_reason`、`device_info`。
      - **建议**　在会话创建时保存 `account_token_version`。租户管理和业务会话再保存 `tenant_version`、`membership_version`，仅业务会话保存 `entitlement_version`。不适用的版本列留空，适用的版本必须存在。每个 `sid` 只保存一份初始快照，刷新时不得覆盖。
    - `iam_refresh_token`：`token_hash` UNIQUE、`session_id`、`issued_at`、`expires_at`、`consumed_at`、`revoked_at`。
      - 已消费的 RT 哈希及其 `session_id` 至少保留到所属会话被撤销、空闲到期或绝对到期。定时清理按会话终态判断，禁止只按单条 RT 的 `expires_at` 删除仍在使用的会话历史。
  - `V2__init_support_tables.sql`：
    - `iam_auth_state_guard`（持久化拒绝意图，含 `state_key`、`operation_id`、`created_at`）。
    - `iam_auth_state_outbox`（状态同步补偿队列，含 `state_key`、`guard_id`、`retry_count`、`next_retry_at`、`last_error`）。
    - `iam_audit_log`（操作人、租户、动作、目标资源、结果、IP/设备、脱敏摘要、时间）。
    - `iam_jwk_key`（`kid` PK、状态 `ACTIVE`/`VERIFY_ONLY`/`RETIRED`、公钥 JWK、**KEK 加密后的私钥密文**、轮换时间窗，支持多实例平滑轮换）。
    - `iam_sso_session`（或 Redis + 按 `account_id` 索引集合）保存登录时的 `account_token_version`，用于 Web SSO 8h/24h 会话控制与改密、`logout-all` 全量撤销。
  - `V3__seed_bootstrap_data.sql`（或启动引导器）：仅在系统引导时初始化固定标识的管理端 `iam-admin-web` 机密客户端与首个平台超级管理员（`must_change_password=true`）。
  - **取消客户端独立启停**　保留 V1～V6 的迁移脚本及 V3 引导校验。[V7](server/src/main/resources/db/migration/V7__drop_client_status.sql) 移除 `iam_client_metadata.status`，保留共享类型 `iam_status` 和会话状态。新库和 V6 升级后的目标结构均以[客户端元数据](docs/iam-v1.sql#L178)为准。
    - 当前处于初始开发阶段，无存量业务客户端，无需迁移或撤销关联会话。应用与数据库同步升级，避免旧实例继续读写已删除的列。
- [ ] **2.2 生产级状态同步底座（**`token/AuthStateService` **+** `infrastructure/`**，修复 POC 5 项隐患）**
  - 沿用 POC 验证通过的“业务校验前置 → 持久化 `iam_auth_state_guard` → Redis `BLOCKED` → DB 变更 + `iam_auth_state_outbox` → 提交后 Lua（`RELEASE_GUARD`/`SAFE_SET`/`RECOVER_SET`）发布”模型，并完成以下 **5 项生产加固**：
    1. **细粒度锁 + 锁外 IO**：替换 POC 的单把全局锁 `pg_advisory_xact_lock(6201)` 为按 `state_key` 哈希的细粒度事务锁（多 Key 按字典序加锁防死锁），严禁持全局 DB 锁执行网络 Redis IO，并避免 `REQUIRES_NEW` 连接池嵌套耗尽。
    2. **订阅时间窗**　`iam:entitlement:{tenant_id}:{product_code}` 在非保护态原样存储 `startsAt` 与 `expiresAt`（Unix 秒），不在写缓存 SQL 中提前将未到生效期的订阅折算为 `DISABLED`。保护态按 §4.1 单独处理。
    3. **Redis TTL 治理与取消全表** `warmUp()`：
       - `iam:session:state:{sid}`：活跃态设 `TTL = (absolute_expires_at - now) + 1 小时缓冲`；撤销写为 `REVOKED` 后设 `TTL = min(剩余绝对有效期, 1 小时)` 覆盖 AT 最大剩余生命周期后自动释放；
       - 账号、租户、成员和订阅键在非保护态设 7~30 天 TTL，过期按需回源。写入 `BLOCKED` 时清除原 TTL，保护态不设过期时间，按 `operationId` 核对后发布最新状态并恢复 TTL。
       - 移除启动全量历史会话 `warmUp()`，改为按需写入并配套定时归档清理历史过期会话。
    4. `guard` **残留保护与恢复**：所有参数和业务校验前置到写 `guard` 之前；提供 `iam_auth_state_guard` 超时残留指标告警与平台管理员运维恢复/重试接口。
    5. **Outbox 指数退避与积压告警**：为 Outbox 重试增加指数退避、死信/积压告警指标。
- [ ] **2.3 账号领域模块（**`identity/`**）**
  - 统一实现 §1.3 的分级密码校验和独立强随机密码生成，覆盖首次引导、建号、重置和改密。
  - 强哈希密码编码器（Argon2id/bcrypt，注意校验输入长度防静默截断）。
  - 账号支持创建、查询、修改、全局停用和启用，不提供账号删除操作。支持 `platform_role` 分配与撤销、微信外部身份查询与解绑。变更 `platform_role` 同步递增 `account_token_version` 并撤销既有 `IAM_ADMIN` 会话。
  - 平台核验后重置密码，按 §1.3 设置目标账号的 `must_change_password`。无论目标账号是否为管理员，都执行阶段 3.2 的全账号会话撤销流程。本人凭旧密码自助改密走阶段 3.3。
  - 定义 `PhoneVerifyProvider` 策略接口（V1 仅实现 `WECHAT_PHONE_CODE`，预留 `SMS_CODE` 扩展点）。
- [ ] **2.4 租户与成员领域模块（**`tenant/`**）**
  - **租户原子创建**　平台管理员必填 `tenant_name`（1～100 字符且非全空白）和 `tenant_code`。服务端按阶段 1 的规则归一化并校验编码，在事务内复核编码及派生用户名 `{tenant_code}_admin` 全局可用性，包含停用记录。
  - 同一事务写入租户（系统生成 UUID）、初始 `TENANT_ADMIN` 账号（按 §1.3 独立生成的强随机密码哈希、`must_change_password=true`）、成员关系和管理员 `iam_role`。提交后一次性返回初始凭证。任一写入失败全部回滚，编码或用户名冲突（含并发唯一约束冲突）返回 `409 RESOURCE_CONFLICT`，由平台管理员换码。
  - **租户管理**：支持极简更正 `tenant_name`（`PATCH /api/admin/tenants/{tenant_id}`，禁止修改 `tenant_code`，不递增 `tenant_version`）；支持租户停用/恢复（递增 `tenant_version` 并通过受控保护同步 Redis）。
  - **成员生命周期**：
    - 按手机号添加成员：复用已有 `PERSONAL` 账号（含恢复成员关系，严禁重置或返回密码）；若不存在则直接创建 `status=ACTIVE`、`must_change_password=false` 的个人账号并生成**独立强随机初始密码**（按 §1.3 生成，提交后一次性展示，PC 与小程序均立即可用）；若曾在该租户被软删除，执行 `UPDATE` 恢复记录、清空 `removed_at` 并递增 `membership_version`。
    - 支持修改 `member_name`（为空时回退 `iam_account.display_name`）；成员禁用/恢复/软删除均递增 `membership_version` 且仅影响该租户会话。
    - 硬性安全约束：`TENANT_ADMIN` 禁止加入第二个租户、初始专用管理员不可删除；任何操作后租户内至少保留 1 个有效管理员；租户管理员不得操作他人全局密码或其他租户数据。
- [ ] **2.5 产品、订阅、客户端与独立事务审计（**`product/`**、**`client/`**、**`audit/`**）**
  - 产品目录支持创建、查询、修改、停用和启用，不提供产品删除操作。产品状态变化递增全部关联订阅的 `entitlement_version`，保留各租户的订阅状态和时间窗。租户订阅支持永久、限期（`starts_at`、`expires_at`）和手动停用，状态或时间窗变化只递增该条订阅版本。
  - [业务客户端登记](docs/openapi-v1.yaml#L1301)与回调 URI 精确白名单管理。任一业务产品均可登记一个或多个 `WEB` 或 `WECHAT_MINI` 客户端，每个业务客户端只关联一个产品。请求中出现 `client_id` 或 `client_secret` 即返回 400。
    - IAM 生成 `cli_` 加去掉连字符的小写 UUID v4，作为独立于 SAS 主键且不可修改的 `client_id`。同一事务写入 SAS 注册表和客户端元数据，标识唯一索引冲突时回滚并重新生成。成功后通过 `client.client_id` 返回，替换配置和轮换密钥均沿用原标识及现有管理路径。
    - WEB 登记和轮换时分别生成 32 字节安全随机值，以无填充 Base64URL 编码为 `client_secret`。IAM 只存单向哈希，明文仅在当次成功响应展示，交由 BFF 保管。WECHAT_MINI 不签发 IAM 客户端密钥。每个小程序登记微信 AppID 和服务端 AppSecret 配置引用，禁止提交密钥明文。
  - **独立事务安全审计**：所有敏感操作及失败/越权/重放安全事件采用 `REQUIRES_NEW` 独立事务（或异步独立落库），确保业务异常回滚不丢失安全审计记录。
- [ ] **2.6 公共管理端 API（**`admin/`**，强制** `IAM_ADMIN` **版本与角色校验）**
  - 平台管理员与租户管理员权限隔离：按 `platform_role` 与 `iam_account_tenant.iam_role` 鉴权；**IAM 管理端过滤器自身同样校验** `IAM_ADMIN` **Token 的** `account_token_version`**、**`sid`**（及租户管理 Token 的** `tenant_version`**、**`membership_version`**）**，防止被封禁/改密管理员在 Token 有效期内继续操作。
  - **客户端管理**　保留查询、登记、配置替换与 Web 密钥轮换。移除 `PUT /api/admin/clients/{client_id}/status` 及对应审计路由，保留历史 `CLIENT_STATUS` 审计记录。列表和登记响应中的 `Client` 均不含 `status`，包括列表中的 `iam-admin-web`。
  - **租户编码预查与创建**　仅允许 `PLATFORM_ADMIN` 和 `PLATFORM_SUPER_ADMIN` 调用。按[接口契约](docs/openapi-v1.yaml#L922)，`GET /api/admin/tenant-code-availability?tenant_code=shjd` 返回规范编码、派生用户名和 `available`。占用时返回 200 和 `available=false`，预查不预留编码。`POST /api/admin/tenants` 独立执行阶段 2.4 的校验和创建。两接口对缺失、非法或保留编码均返回 `400 INVALID_REQUEST`。
- [ ] **2.7 面向业务后端的内部成员协同 API（V1 轻协同）**
  - **业务后端**负责判断操作者能否查成员，使用已验证的当前租户构造内部请求路径。禁止把浏览器提供的租户直接拼入路径。两租户订阅同一产品时，由业务后端拒绝当前租户之外的操作（AC-19）。
  - **IAM** 校验服务凭证（如 OAuth2 Client Credentials + IP 白名单），从服务身份解析 `product_code`，校验目标租户启用且订阅有效（不满足返回 `403`）。检索和批量查询均按路径 `tenant_id` 限定数据范围，即使批次混入其他租户的账号 ID 也不得返回其他租户的成员资料。记录审计上下文，实施限流和分页上限。服务凭证代表业务系统，个人的业务权限由该系统校验。
  - `GET /internal/iam/tenants/{tenant_id}/members?keyword=&page=&size=`：**仅返回有效成员**，支持姓名（`member_name`/`display_name`）检索；**手机号禁止任意子串模糊匹配**（仅精确匹配或后 4 位匹配，防逐位反推明文手机号）；返回最小字段 `{account_id, display_name, phone_masked, member_status}`。
  - `POST /internal/iam/tenants/{tenant_id}/members/batch`：按 `account_id` 集合（上限 200）批量返回 `{account_id, display_name, phone_masked, member_status}`，**必须包含已停用及已软删除的历史成员**，支撑 AC-10 离职历史责任人展示。
- [ ] **2.8 敏感操作保护**　封装 Redis 限流、脱敏审计和告警事件，先覆盖密码重置、成员移除、产品停用，阶段 3 接入登录和微信绑定。建议参数见 §4.3。

**阶段 2 交付物**：完整 Flyway DDL、核心管理 API、内部成员查询 API、生产加固版状态同步服务、独立事务审计及覆盖越权/状态机/事务回滚的单元测试与集成测试。

---

### 阶段 3：统一认证引擎、Token 生命周期、回源接口与前端门户

**目标**　整合 SAS 认证引擎、改密与登出、多产品微信小程序登录与按 AppID 独立绑定、内部状态回源 API，并交付 Auth Portal 与公共管理平台前端。

- [ ] **3.1 JWK 持久化密钥管理与 JWT RS256 引擎（**`token/`**）**
  - 从 `iam_jwk_key` 加载（经外置 KEK 解密私钥）并定时刷新多版本 RSA 密钥对；实现管理端触发在线密钥轮换（新密钥 `ACTIVE` 签发，旧密钥降级 `VERIFY_ONLY` 保留过渡窗口直至旧 Token 全部自然过期后 `RETIRED`），多实例无需重启平滑一致。
  - 通过 SAS 暴露 `GET /.well-known/jwks.json` 与 `GET /.well-known/openid-configuration`。
  - 复用 POC `AccessTokenCustomizer`：
    - 所有 Access Token 的 `aud` 固定为单元素字符串数组。签发和验签均遵循 §1.3，拒绝标量字符串、空数组、多元素数组及错误受众。
    - 业务 Token 包含 `iss`、`sub`、`aud`（如 `["FORM"]`）、`jti`、`iat`、`exp`、`sid`、`tenant_id`、`client_id`、`client_type`、`account_token_version`、`membership_version`、`entitlement_version`、`tenant_version`。`exp` 取 `now + 30m`、会话空闲到期、会话绝对到期和订阅到期中的最早时间，永久订阅忽略订阅到期项。
    - 管理端 Token 使用 `aud=["IAM_ADMIN"]`，两类管理 Token 均含 `account_token_version`、`sid`。平台管理无租户和订阅声明。租户管理含 `tenant_id`、`tenant_version`、`membership_version`，无业务订阅声明。
- [ ] **3.2 会话、Refresh Token 轮换重放与内部回源 API（**`token/`**）**
  - 复用并持久化 POC 的 `RefreshTokenRotationAuthenticationProvider` 与 `RefreshTokenStore`：256 位随机 RT 仅存 SHA-256 哈希、空闲 7 天 / 绝对 30 天（可配置）、每次刷新重校全量权威状态、原子消费旧 RT、检测到已消费 RT 重放时独立提交撤销整条 `sid`，再返回 `REFRESH_REPLAY_DETECTED`（Web 为 HTTP 400 `invalid_grant`，小程序为 HTTP 401）。
  - **建议采用会话版本快照**　Web 与小程序共用刷新逻辑，刷新与授权变更按相同的 `state_key` 加锁。事务内先复核 RT 的客户端归属和类型，归属匹配的已消费 RT 即使在产品停用期间也必须触发重放撤销。正常刷新再校验会话期限、业务产品启用状态、订阅、其他授权条件及阶段 2.1 的全部适用版本。状态无效、存在拒绝意图或版本不符时拒绝换发。只有全部通过才消费并轮换 RT，保留已消费哈希。成员重加、租户恢复、产品重新启用或订阅重开后，旧会话仍因版本不符而失效。局部变更无需扫描并批量修改其他会话。
  - 实现 `POST /internal/iam/auth-state`：校验内部服务凭证与会话归属，从同一 PG 快照读取 5 类状态（合入 `iam_auth_state_guard`），经 Lua `RECOVER_SET` 回填 Redis（带 TTL）并返回 JSON 状态；Redis 故障时仍返回权威 PG 状态并登记 Outbox 补偿。
  - 实现退出接口：
    - `POST /api/auth/logout`：撤销当前 `sid`（同步写 Redis `REVOKED` + Outbox 补偿）；Web 端退出时同步提供 Auth Portal SSO Cookie 清理机制，防止跳转登录页后自动静默重登死循环。
    - `POST /api/auth/logout-all` 统一执行四步。① 递增 `account_token_version`。② 撤销该账号跨设备、租户和产品的全部 Refresh 会话。③ 撤销全部 Web SSO 会话。④ 发布最新账号和会话状态，清理当前浏览器会话。依照阶段 2.2 写入保护态、持久化撤销与 Outbox，提交后更新 Redis。若 SSO 存在 Redis，复用前必须核对账号版本，防止清理延迟导致静默重登。对并发刷新或切租户，旧版本不得换发新凭证。
- [ ] **3.3 Web 登录、改密、SAS 授权流与租户切换（**`auth/`**）**
  - `POST /api/auth/login` 业务入口支持手机号和密码，管理入口支持用户名或手机号和密码。按 §1.3 校验相应角色，登录限流同时覆盖账号与来源 IP（见 §4.3）。
  - `POST /api/auth/change-password` 支持已登录用户凭旧密码自助改密，以及管理员本人按 §1.3 完成强制改密。旧密码按原规则核验，新密码须符合 §1.3。成功后更新密码哈希、清空 `must_change_password`，执行阶段 3.2 的全账号会话撤销流程并重新登录。
  - 复用并完善 POC `TenantAuthorizationFlow`（接入 SAS `GET /oauth2/authorize` 与 `POST /oauth2/token`）：
    - 业务 Web 登录和 SSO 复核客户端登记、类型与产品启用状态。签码和兑换保留客户端行锁，复核最新回调白名单与授权，保留 PKCE 和机密客户端认证。拦截 `TENANT_ADMIN` 账号申请非 `IAM_ADMIN` 业务客户端授权。
    - 管理员通过 Web 登录时，命中 §1.3 强制改密条件则先进入改密页，完成前不签发管理授权码。普通用户无需此步骤。
    - 依据已注册客户端及服务端核验的角色按 §1.3 分支授权。将新 `sid` 和适用的 `tenant_id` 持久化绑定到 `oauth2_authorization`，平台管理无需 `tenant_id`。
  - Web SSO 会话管理：Auth Portal 独立域名 `HttpOnly` + `Secure` + 合理 `SameSite` Cookie + CSRF 防护；空闲 8 小时、绝对 24 小时，服务端持久化并按 `account_id` 索引支持全量撤销。
  - 上下文接口包括 `GET /api/iam/me`、`GET /api/iam/tenants/{tenant_id}/products`、`GET /api/iam/tenants/{tenant_id}/membership`。
  - **业务 Web 切换租户方案（建议）**
    1. 业务 Web 经 BFF 获取当前产品的可用租户列表，仅有多个可选项时展示切换入口。用户选择后只提交 `target_tenant_id`。
    2. BFF 携带当前会话调用 `POST /api/auth/switch-tenant`。IAM 校验来源会话、账号、客户端登记和关联产品启用状态，沿用可信的 `sub`、`client_id` 和产品，重查目标租户启用状态、本人有效成员关系及订阅状态和时间窗。来源有效但目标无权限返回 `403`，不创建新会话。
    3. 成功时签发新 `sid` 和 AT/RT，按目标租户记录授权版本，绝对截止时间沿用原会话，空闲截止时间不晚于绝对截止时间。保留原 `sid`，两者可独立刷新和退出。
    4. BFF 成功后才切换当前会话，业务 Web 清空原租户数据并重新加载本地档案及权限。失败时保留原上下文。多标签页共用会话时，BFF 更新上下文版本并拒绝携带旧版本的写请求，提示旧页面重新加载。
- [ ] **3.4 微信小程序登录与按 AppID 独立绑定（**`auth/` **+** `identity/`**）**
  - 实现 `POST /api/auth/wechat/login` 及 `POST /api/auth/wechat/bind`。V1 全流程不依赖 `unionid`，即使微信返回该字段也不据此关联账号。
    1. 服务端按 `client_id` 核对 `WECHAT_MINI` 登记，从登记关系确定产品和微信配置。确认产品已启用后，以 `wx.login()` 临时 `code` 换取 `openid`。登录和绑定请求均不接受客户端指定产品。
    2. 按 `(WECHAT_MINI, app_id, openid)` 查询绑定。命中则取出 `account_id`，直接进入第 4 步。
    3. 当前 AppID 未命中时，即使其他小程序已绑定，也返回 `409 UNBOUND_EXTERNAL_IDENTITY` 和短时一次性绑定凭证。Redis 保存凭证对应的 `client_id`、`product_code`、`app_id`、`openid`，有效期 5 分钟。用户通过 `getPhoneNumber` 授权后，前端提交绑定凭证和 `phone_code`。
       - 服务端校验并消费凭证，复核登记映射和产品启用状态后，通过 `WechatPhoneVerifyProvider`（`WECHAT_PHONE_CODE`）向微信核验手机号。客户端传入的明文手机号、`openid` 或 `unionid` 均不可作为身份依据。未匹配到已有个人账号时拒绝绑定，提示联系租户管理员添加成员。不同 AppID 核验到同一手机号时，匹配同一已有 `PERSONAL` 账号。该账号在当前小程序已绑定其他微信号时返回 `409 IDENTITY_CONFLICT`。核验通过后仅确定待绑定的 `account_id`，此时不写入绑定关系。
    4. 首次绑定和已绑定登录均须校验账号状态，按 §1.3 筛选当前产品订阅有效的可用租户。无可用租户时返回 `403 NO_AVAILABLE_TENANT`，不新增绑定或会话，也不更改最近租户。
    5. 在同一数据库事务内复核登记映射、产品和账号状态。映射变化或失效时拒绝请求并要求重新登录。首次绑定时写入当前 AppID 的独立绑定记录，已绑定登录时复核原绑定归属。随后复核所选租户的授权，创建会话并签发双 Token。AT 的 `aud` 仅包含登记产品的编码，最近租户按 `(account_id, product_id)` 保存。事务内任一步失败均回滚全部写入，已消费的绑定凭证不恢复。提交成功后才返回双 Token。
  - `POST /api/auth/refresh` 按 `client_id` 核对小程序登记与 RT 归属，禁止跨客户端刷新。沿用阶段 3.2 的轮换和重放检测规则。
- [ ] **3.5 Auth Portal 与公共管理平台前端（**`web/`**）**
  - **Auth Portal（**`apps/portal`**）**：统一登录页（业务入口手机号登录、管理入口用户名/手机号登录）、强制改密页、已登录自助改密弹窗/页、租户管理入口的多租户确认页、无可用租户（`403`）友好提示页、OAuth2 授权回跳页。
  - **公共管理平台（**`web/apps/admin`**）**　Vue 页面经同源 BFF 发起登录、访问管理接口和退出。
    - 初始凭证展示区提供“一键复制账号及密码”，租户新建时复制专用管理员用户名和初始密码，个人账号新建时复制手机号和初始密码。复用或恢复已有账号时隐藏该区域。
    - 平台管理员视图：租户列表与新建（必填名称和编码，按服务端规则校验并只读预览 `{tenant_code}_admin`，提示编码永久不可改。失焦预查，忽略过期响应，冲突提示换码，成功后一次性展示初始凭证）、更正 `tenant_name`、租户停用/启用、产品目录管理、租户订阅管理（含 `starts_at`/`expires_at`）、全局账号查询/禁用/重置密码/`platform_role` 分配/微信解绑、OAuth 客户端管理（Web 和小程序登记均可选择全部业务产品，无客户端状态列和启停按钮，登记表单不提供凭证输入框，成功后可复制只读标识，WEB 登记或轮换时仅展示一次新密钥）、JWK 密钥轮换、审计日志查询、Outbox/`guard` 异常状态查看与恢复。
    - 租户管理员视图：本租户成员列表、按手机号添加成员（选填 `member_name`，新建账号一次性展示随机初始密码并提示已有账号沿用原密码）、成员禁用/恢复/软删除、租户管理员角色分配。

- [ ] **3.6 管理端 BFF（建议放在** `server/src/main/java/com/iam/admin/bff/`**）**
  - 沿用现有 Spring Boot 应用和 `iam-admin-web` 机密客户端。Nginx 将管理站点的 `/bff/admin/*` 转至该包的控制器，无需新增部署单元。
  - 服务端发起 PKCE S256 授权，接收回调、校验 `state`、兑换授权码并校验 ID Token 的 `nonce`。客户端密钥及 AT/RT 仅由服务端持有。浏览器仅持管理站点的 `HttpOnly`、`Secure`、合理 `SameSite` 会话 Cookie，写请求校验 CSRF。
  - BFF 代理管理 API，保留阶段 2.6 的角色与会话校验。同会话并发刷新合并为一次，退出时按范围调用阶段 3.2 的接口，并清理 BFF 会话和 Cookie。

**阶段 3 交付物**　完整认证与回源服务端 API、管理端 BFF、独立部署的 Auth Portal 与公共管理平台前端、OpenAPI 联调文档、全流程端到端自动化测试。

---

### 阶段 4：跨语言接入规范落地与智能填报（NestJS）首个样板联调

**目标**：以《IAM 跨语言接入规范》为唯一契约，由智能填报系统（**NestJS 后端兼任 Web BFF 并承载 AI 能力**）按规范自主完成接入联调（不建跨语言通用 SDK），验证全链路安全与免同步协同。

- [ ] **4.1 智能填报后端（NestJS）鉴权守卫与 Web BFF 实现**
  - **Web BFF 机密客户端**：在 NestJS 中实现 `/auth/login`（生成 PKCE S256 + `state`/`nonce` 跳转 Auth Portal）、`/auth/callback`（持 `client_secret` + `code_verifier` 换取 AT/RT）、`/auth/refresh`（服务端会话锁 Single-Flight 彻底防止浏览器多 Tab 并发刷新触发重放误杀）、`/auth/switch-tenant`（代理调用 IAM 并更新 BFF 会话）、`/auth/logout`（撤销 IAM `sid` + 清理本地 Cookie 与 SSO 会话）；浏览器仅持 `HttpOnly` + `Secure` + 合理 `SameSite` Cookie 并配 CSRF 防护。
  - **本地 JWT 验签（**`jose`**）**　拉取缓存 `/.well-known/jwks.json`（未知 `kid` 限频刷新），强制校验 `RS256`、`iss`、`exp`/`nbf`。FORM 仅接受 `Array.isArray(aud) && aud.length === 1 && aud[0] === "FORM"`。
  - **Redis 只读 ACL 校验（**`ioredis`**）**　使用 `FORM` 专用只读 ACL 账号单次 `MGET` 读取 5 类 Key，严格校验 4 层版本号相等、账号/租户/成员/订阅/会话状态有效，按 §4.1 校验含永久订阅的时间窗口及会话空闲/绝对有效期。
  - **缓存缺失回源与 Fail-Closed**　已读到 `BLOCKED` 时按 §4.1 立即拒绝。未观察到拒绝状态且有键缺失或读取失败时，经进程内 Single-Flight 合并并发调用 `POST /internal/iam/auth-state`。回源仍为保护态或双故障时返回 `503 AUTH_STATE_UNAVAILABLE`。
  - `IamAuthGuard` **与** `@CurrentUser()`：向业务接口及智能填报内部 AI 接口（含流式 SSE）统一注入可信 `UserContext`；禁止从请求 Body/Query 读取操作者 `account_id`/`tenant_id`。
- [ ] **4.2 本地档案映射与跨系统成员协同落地**
  - **业务仓库负责**　智能填报依据可信 `UserContext` 判定产品准入、功能权限和数据范围，执行租户隔离。IAM 无需接收业务权限列表，也不参与单次业务请求的放行决策。业务 Web 按阶段 3.3 提供切换入口并验证会话独立性。
  - **首批用户录入**　公共底座可用后，平台管理员填写名称和编码创建租户并开通智能填报（`FORM`），租户管理员在公共管理平台按手机号添加首批成员。智能填报负责为这些成员配置本地业务权限。
  - **联调时确认**　租户专用管理员不能进入智能填报，首位登录的成员也不会自动获得管理权限。由智能填报团队确定如何给首位业务管理员授权。
  - **本地档案**　智能填报按 `(account_id, tenant_id)` 唯一定位成员档案。需求 §5.1 的 `form_user` 仅为示例，具体表结构由业务团队设计。
  - **预绑定（模式 A）**　业务后端校验本地权限，按阶段 2.7 从当前上下文取 `tenant_id`，调用 `GET /internal/iam/tenants/{tenant_id}/members` 检索有效成员，预先建立本地档案并分配门店/角色。批量回填沿用相同租户约束。
  - **幂等懒加载**　首次登录按 `(account_id, tenant_id)` 查找档案。已预绑定的成员沿用原有档案和权限，尚无档案的成员幂等建档，默认无业务权限（返回 `403 LOCAL_USER_NOT_AUTHORIZED`）。
  - **列表姓名回填**：调用 `POST /internal/iam/tenants/{tenant_id}/members/batch` 回填并写入业务独立 Redis 短缓存（`biz:iam_profile:{tenant_id}:{account_id}`，TTL 3~5 分钟）；验证离职/停用成员被实时拦截且历史记录姓名不丢失、可交接。
- [ ] **4.3 小程序端与黑盒验收脚本**
  - 以 `FORM` 小程序做真机联调，无需微信开放平台。分别跑通首次登录（`409` 后一键授权手机号）和再次登录（按 `app_id + openid` 复用绑定，无需再次授权手机号），覆盖 0/1/≥2 个可用租户、本地安全存储 Token 和 Single-Flight 刷新。
  - 沉淀**语言无关的 HTTP 黑盒安全验收脚本**（演进自 POC `03-invalidation-matrix.sh`），作为智能填报及未来所有多语言业务系统上线前的统一准入测试。

**阶段 4 交付物**：智能填报（NestJS 含 BFF 与 AI 接口）端到端联调验收记录、冻结版《IAM 跨语言接入规范》、跨语言黑盒安全验收脚本。

---

### 阶段 5：安全加固、并发性能与全量验收测试

**目标**　围绕 V1.4 安全要求、POC 遗留的性能量化项及本次评审后的 21 条验收标准执行自动化回归、时钟推进测试、并发压测与故障注入演练。

- [ ] **5.1 并发、时钟推进与安全专项测试**
  - **并发授权码与 RT 重放测试**：多线程并发兑换同一授权码（仅 1 次成功）；跨客户端/篡改 `redirect_uri`/错误 `code_verifier` 拒绝；重放已消费 RT 立即撤销整条 `sid`；验证 BFF 服务端会话锁下浏览器多 Tab 并发刷新不误判重放。
  - **时钟推进集成测试（基于注入的** `Clock`**）**：验证 AT 30 分钟过期、RT 7 天空闲/30 天绝对过期、切租户不突破原绝对上限、订阅未来 `starts_at` 到点自动生效与 `expires_at` 到点实时拦截、JWK 公钥轮换过渡窗口与退役拦截。
  - **密码策略与交付回归**　按 §1.3 验证三类账号的长度上下限及越界、字符类别不足、非法字符、旧密码兼容。核对新账号独立生成密码、提交后一次性展示及复制内容，回滚、复用或恢复时不得返回或展示密码。
  - **凭证与会话回归**　验证缺失 `password_hash` 的账号无法入库。分别重置管理员与普通用户密码，验证仅管理员需要在 Web 强制改密。多次刷新延长空闲期，在最早的 RT 过期后、会话仍有效时运行清理任务，再重放该 RT，仍须识别并撤销整个 `sid`。并发刷新与全局退出完成后，原会话不可再用。
  - **租户编码与并发创建**　验证长度边界、非法字符、保留编码、派生用户名冲突、停用不释放和更名不可改码。用 ` SHjd ` 与 `shjd` 预查后并发创建，仅一个成功，另一个返回 409，库中仅有一组租户、`shjd_admin` 和成员关系。
  - **越权与隔离渗透测试**：
    - `IAM_ADMIN` Token 访问业务 API / 业务 Token 访问管理 API / 产品 A Token 访问产品 B API / `TENANT_ADMIN` 登录业务产品 → 全部拒绝。
    - 租户管理员操作其他租户或重置他人密码、把 `TENANT_ADMIN` 加入第二个租户 → 拒绝。
    - 业务后端验证同产品下的跨租户请求被拒绝（AC-19）。IAM 内部接口验证服务凭证无效、未订阅、手机号任意子串探测被拒绝，混合租户的批次只返回路径租户的成员。
    - FORM 的 AT 仅接受 `["FORM"]`，拒绝 `"FORM"`、`[]`、`["FORM","POS"]`、`["IAM_ADMIN"]`。管理 API 同样验证单元素数组和指定受众。
    - 用两个产品、不同 AppID 和同一手机号验证 AC-06。即使两个 AppID 的 `openid` 字符串相同，仍分别核验手机号。检查 `aud`、最近租户和刷新令牌的隔离，并验证停用一个产品不影响另一产品的登录与刷新。
    - 拦截业务数据层跨 `tenant_id` 读写和删除。验证客户端伪造手机号、`openid` 或 `unionid` 无法绕过绑定，同一账号在当前小程序绑定其他微信号时返回 `409 IDENTITY_CONFLICT`。
    - 异常回滚场景（登录失败、越权、RT 重放）核验 `iam_audit_log` 独立事务落库不丢失。
- [ ] **5.2 性能量化与故障注入演练（补齐 POC 报告 4.3 留项）**
  - 量化并记录基准延迟（p50/p95/p99）：JWT 本地验签 + Redis MGET 命中、单 Key 缺失回源、全缓存清空防惊群回源、细粒度锁下多租户并发登录/变更吞吐、历史会话表大样本查询计划（打开类似 POC `IAM_QUERY_PLAN_TEST` 的索引核验）。
  - Redis 宕机/清空演练（回源恢复 + 双故障 `503 AUTH_STATE_UNAVAILABLE`）、Outbox 补偿演练（模拟写 Redis 失败 → `guard` 保护 → 恢复追平）、限流（`429`）与全链路日志脱敏扫描。
  - 覆盖 §4.3 的阈值边界、超限后未发生写入、到期恢复、不同主体互不影响、审计脱敏及告警去重。
- [ ] **5.3 V1 验收矩阵全量签收**　对照第 5 节逐项验证 AC-01～AC-19、AC-21、AC-23，共 21 项。

**阶段 5 交付物**：安全与故障注入测试报告、性能基线报告（含回源分位耗时与并发锁吞吐）、V1 验收签收单。

---

### 阶段 6：上线交付与多业务推广接入

**目标**：完成标准 SaaS 生产部署、可观测性建设与多产品推广接入。

- [ ] **6.1 生产部署与可观测性**
  - 按 §4.3 接入敏感操作告警，结合灰度期正常操作量调整限流和告警阈值。
  - 完成生产 Docker/Nginx/TLS（分离 Auth Portal 与 Admin Origin）、PostgreSQL 备份、Redis 独立实例与按产品独立 ACL 策略、KEK 主密钥安全挂载。
  - 接入 Actuator/Micrometer 监控看板与告警：登录成功率与失败原因分布、RT 刷新与重放告警、授权码兑换失败、版本校验拒绝、Redis 故障/Fail-Closed 告警、**Outbox 积压告警与** `iam_auth_state_guard` **超时残留告警**。
- [ ] **6.2 后续业务系统按需接入**
  - 输出《业务系统接入检查清单》，覆盖客户端注册、JWKS 验证、按产品申请 Redis 只读 ACL、`(account_id, tenant_id)` 身份映射、租户隔离测试与黑盒验收脚本。
  - 各系统接入时再结合实际用户表和数据确定映射方式。若届时已有本地账号，单独评估是否需要迁移，核验账号归属后才能绑定，禁止仅凭手机号自动合并。
  - 待同一语言栈业务系统达到 2~3 个时再按需抽象公共 SDK。
  - **新增小程序**　按 AppID 核验主体认证、`getPhoneNumber` 权限及额度，向 IAM 注入对应的 AppSecret，将引用名加入 `iam.wechat.secret-refs`。按任务 2.5 登记客户端，按 AC-06 验证独立绑定与产品授权。
- [ ] **6.3 V2+ 扩展口复核**
  - **微信 UnionID**　保留可空的 `unionid` 字段。后续如需跨小程序自动关联，再单独评估微信开放平台接入和身份冲突处理。新增小程序无需等待此扩展（见需求文档 §7.3）。
  - 复核 `PhoneVerifyProvider`（未来零改库接入 `SMS_CODE`）、`iam_auth_state_outbox`（未来投递外部变更事件）、内部接口命名空间（未来按需启用 `find-or-create`）无架构阻塞。

**阶段 6 交付物**　生产上线手册、监控告警看板配置、业务系统接入检查清单及已接入系统的上线记录。

---

## 4. 关键技术契约速查（跨语言实现金标准）

### 4.1 Redis 授权状态键、JSON Schema、TTL 与 ACL 边界

所有 5 类授权状态键使用纯 JSON 字符串，时间戳为 **Unix 秒（整数）**。下表列出非保护态。账号、租户、成员、订阅共用独立的保护态格式。Redis 键值和 `POST /internal/iam/auth-state` 响应中对应的保护态对象都只含两个必填字段，例如 `{"status":"BLOCKED","operationId":"11111111-1111-4111-8111-111111111111"}`。

| Redis Key 模式 | 非保护态 JSON 字段契约 | 非保护态 TTL 策略 | 业务只读 ACL |
| --- | --- | --- | --- |
| `iam:account:ver:{account_id}` | `{"status":"ACTIVE\|DISABLED","version":1}` | 7~30 天（过期回源） | 允许 GET/MGET |
| `iam:tenant:{tenant_id}` | `{"status":"ACTIVE\|DISABLED","version":1}` | 7~30 天 | 允许 GET/MGET |
| `iam:membership:{account_id}:{tenant_id}` | `{"status":"ACTIVE\|DISABLED\|REMOVED","version":1}` | 7~30 天 | 允许 GET/MGET |
| `iam:entitlement:{tenant_id}:{product_code}` | `{"status":"ACTIVE\|DISABLED","version":1,"startsAt":1700000000,"expiresAt":1800000000\|null}` | 7~30 天 | 仅限本产品前缀 `*:PRODUCT_CODE` |
| `iam:session:state:{sid}` | `{"status":"ACTIVE\|REVOKED","idleExpiresAt":...,"absoluteExpiresAt":...}` | 活跃态 `(absoluteExpiresAt - now) + 1h`；撤销态 `min(剩余绝对有效期, 1h)` | 允许 GET/MGET |
| SSO 会话 / 微信 `409` 绑定凭证 / 限流键 | 内部秘密与短时状态 | 绑定凭证 5 分钟；SSO 按 8h/24h | **严禁业务端访问** |

> **保护态规则**　`status` 固定为 `BLOCKED`，`operationId` 为本次 guard 的 UUID。禁止附带 `version`、`startsAt`、`expiresAt` 或其他字段。保护态不设过期时间。会话键仅用 `ACTIVE` 和 `REVOKED`。
>
> 1. 业务端从 Redis 或回源结果读到任一 `BLOCKED` 时，立即拒绝并返回 `503 AUTH_STATE_UNAVAILABLE`，不得用其他快照放行。非保护态校验适用版本和状态。产品停用时，`entitlement.status` 为 `DISABLED`，否则取租户订阅状态。订阅须满足 `startsAt <= now && (expiresAt == null || now < expiresAt)`，会话须满足 `now < idleExpiresAt && now < absoluteExpiresAt`。
> 2. 业务端自身成员展示短缓存（如 `biz:iam_profile:{tenant_id}:{account_id}`，TTL 3~5 分钟）必须存放在**业务独立 Redis** 中，严禁写入 IAM Redis。

### 4.2 稳定业务错误码基线（与 POC 验证报告对齐）

| HTTP 状态码 | 稳定业务错误码 | 触发场景与客户端/BFF 处理 |
| --- | --- | --- |
| `400` | `INVALID_REQUEST` / `INVALID_REDIRECT_URI` / `INVALID_PKCE` | 参数或 OAuth 回调非法，不自动重试 |
| `401` | `TOKEN_EXPIRED` | Access Token 过期；经 BFF/客户端 Single-Flight 仅刷新一次 |
| `401` | `SESSION_REVOKED` / `ACCOUNT_DISABLED` / `ACCOUNT_VERSION_MISMATCH` / `TENANT_DISABLED` / `TENANT_VERSION_MISMATCH` / `MEMBERSHIP_REVOKED` / `MEMBERSHIP_VERSION_MISMATCH` / `ENTITLEMENT_VERSION_MISMATCH` / `REFRESH_REPLAY_DETECTED` | 凭证、版本或会话失效；立即清理当前会话并重新认证（或引导切换其他有效租户） |
| `403` | `PRODUCT_NOT_SUBSCRIBED` | 当前租户未开通、未到 `startsAt` 生效期、已停用或已过 `expiresAt`；提示联系管理员 |
| `403` | `NO_AVAILABLE_TENANT` | 登录后针对目标产品可用租户数为 0；展示无权限访问提示 |
| `403` | `LOCAL_USER_NOT_AUTHORIZED` / `FORBIDDEN_ADMIN_SCOPE` | 业务本地档案未授权（含懒加载默认状态）或管理端越权 |
| `409` | `UNBOUND_EXTERNAL_IDENTITY` | 小程序首次登录未绑定账号；携带短时绑定凭证引导微信一键手机号授权绑定 |
| `409` | `IDENTITY_CONFLICT` | 该手机号对应账号已在当前小程序 `app_id` 绑定其他微信号；提示联系管理员解绑 |
| `429` | `RATE_LIMITED` | 登录、改密、密码重置、成员移除、产品停用、微信绑定或内部检索过于频繁，按 `Retry-After` 提示稍后重试 |
| `503` | `AUTH_STATE_UNAVAILABLE` | Redis 及回源均故障触发 Fail-Closed；按请求幂等性决定重试，严禁放行 |

### 4.3 敏感操作限流与异常告警建议

下表为联调起始值，按操作独立配置，生产值依据实际流量调整。各维度单独计数，任一维度超限即在执行操作前返回 `429 RATE_LIMITED` 和 `Retry-After`。Redis 原子计数并设置窗口过期时间。登录按失败次数计，其余按已通过身份或绑定凭证校验的请求次数计。

| 操作 | 建议限额 | 触发告警的示例 |
| --- | --- | --- |
| 密码登录 | 每账号 5 次失败/5 分钟，每 IP 60 次失败/5 分钟 | 同 IP 在 5 分钟内登录失败涉及 10 个账号 |
| 密码重置 | 每目标账号 3 次/15 分钟，每操作者 10 次/15 分钟 | 同一操作者 15 分钟内重置 5 个不同账号 |
| 成员移除 | 每租户内每操作者 10 人/分钟，批量按人数计 | 同一租户 5 分钟内成功移除 20 人 |
| 租户产品停用 | 每操作者 5 次/10 分钟 | 同一操作者 10 分钟内停用 3 个租户的订阅 |
| 微信手机号绑定 | 每 `app_id + openid` 5 次/10 分钟 | 同一微信身份 10 分钟内出现 3 次绑定冲突 |

记录操作、操作者、租户、目标、结果和请求 ID，审计覆盖成功、拒绝和限流。计数键里的登录标识与微信标识使用带密钥的摘要，告警只带脱敏摘要和审计定位信息。任一主体同一操作 5 分钟内收到 3 次 `429` 也告警，按操作、主体和规则在 10 分钟内合并重复告警。告警本身不自动禁用账号。

---

## 5. V1 验收标准与测试验证矩阵

以下 21 项参与 V1 签收。AC-01～AC-16 对应需求 §13.1，其余 5 项为本次评审补充。涉及本地权限、业务数据和业务 Web 操作的用例由业务系统负责实施并参与联调。

| 编号 | 验收标准 | 验证方式与对应阶段 |
| --- | --- | --- |
| AC-01 | 同一账号加入两个租户并可登录后切换租户（0 租户拒绝、1 租户自动绑定、≥2 租户按最近可用租户或稳定顺序自动进入），不同租户下本地业务角色互不影响 | 集成测试 + 智能填报（NestJS）端到端测试（阶段 3/4） |
| AC-02 | 租户 T1 开通多个产品时，账号可访问处于 `startsAt ~ expiresAt` 生效窗内且具本地业务权限的产品 | 时钟推进测试 + 集成测试（阶段 4/5） |
| AC-03 | 停用 T1 的 FORM 订阅只阻止 T1 的 Web 和小程序访问 FORM，不影响 T2 或 T1 的其他产品。全局停用 FORM 影响所有租户的两端，管理入口仍可用 | 集成测试（验证 `entitlement_version` 隔离，阶段 2/5） |
| AC-04 | 从 T1 软删除或禁用成员不影响其在 T2 的成员关系与会话；恢复或重新添加后旧 Token 不得复活 | 集成测试（验证 `membership_version` 递增，阶段 2/5） |
| AC-05 | 新密码符合 §1.3，旧密码仍可按原规则核验。账号全局禁用、旧密码自助改密、强制改密或平台重置密码后，该账号全部既有会话及 Web SSO 会话失效 | 集成测试（验证 `account_token_version` + SSO 撤销，阶段 3/5） |
| AC-06 | 不同产品的两个 AppID 未绑定时各自返回 `409 UNBOUND_EXTERNAL_IDENTITY`。无论微信是否返回 `unionid`，均独立核验手机号。相同号码匹配同一已有个人账号，首次绑定与会话、最近租户在同一事务中提交。无可用租户或事务失败时不留下新绑定、会话或偏好变更，已消费的凭证不可重用。再次登录复用各自绑定，无需重复授权手机号。解绑一个 AppID 不影响另一个。按产品隔离 `aud` 和最近租户，禁止跨客户端刷新。手机号不存在时拒绝绑定，绑定冲突返回 `409 IDENTITY_CONFLICT`，客户端伪造身份信息无法绕过核验 | 多产品 Mock 微信接口测试 + 智能填报小程序真机联调（阶段 3/4/5） |
| AC-07 | 业务端仅使用可信 Token 上下文确定 `account_id`、`tenant_id`、`product_code` | 代码审计 + 参数篡改黑盒测试（阶段 4/5） |
| AC-08 | 业务端按 `(account_id, tenant_id)` 幂等创建/查询本地档案，支持检索预绑定与登录懒加载 | 智能填报联调与并发幂等测试（阶段 4） |
| AC-09 | 业务后台只能检索及批量回填当前租户成员。IAM 验证服务和订阅，查询限定在路径租户。检索仅返回有效成员，禁止手机号任意子串匹配 | IAM 内部 API 集成测试 + 业务端租户隔离测试（阶段 2/4/5） |
| AC-10 | 成员在 IAM 被停用或移除后，业务端实时拒绝访问，且 `batch` 仍可回填历史停用/软删责任人姓名与状态，业务历史记录不报错、不丢失 | 智能填报离职交接场景测试（阶段 4/5） |
| AC-11 | 跨租户数据访问测试（读/写/删）全部通过 | 业务数据隔离集成测试（阶段 4/5） |
| AC-12 | 授权码不可重复兑换、不可跨客户端兑换、不可用于未登记回调地址，PKCE S256 强制校验 | 并发与安全专项测试（阶段 3/5） |
| AC-13 | JWK 公钥在线平滑轮换后，新旧有效 Token 在过渡窗口内均可正确验证，退役后拒绝 | 多实例 JWK 轮换集成测试（阶段 3/5） |
| AC-14 | 平台管理员手填编码，预查与创建均校验编码和派生用户名，非法编码返回 400，创建冲突返回 409，编码永久不可改且停用不释放。租户与初始管理员原子提交（首次强制改密）；普通员工建号不强制改密。两类新账号均按 §1.3 独立生成强随机初始密码，提交后一次性展示并支持一键复制账号及密码，复用或恢复时不重置、不返回密码；`TENANT_ADMIN` 不可加第二租户/不可进业务；租户管理员不可改他租户或他人全局凭证 | 编码预查与并发创建测试 + 事务回滚测试 + 凭证展示与复制测试 + 管理端越权测试（阶段 2/3/5） |
| AC-15 | RT 轮换、重放检测、7天空闲/30天绝对到期、切租户不突破绝对上限、单会话/全局退出（无 SSO 自动重登死循环）、租户停用/恢复全部通过 | 基于 `Clock` 的状态机集成测试（阶段 3/5） |
| AC-16 | 本地档案懒加载默认拒绝（`403 LOCAL_USER_NOT_AUTHORIZED`）；管理端 Token（`IAM_ADMIN`）不可访问业务 API；`IAM_ADMIN` 自身亦受版本与 `sid` 撤销约束 | 安全鉴权与跨语言黑盒测试（阶段 4/5） |
| AC-17 | 平台管理员无租户、租户管理员所在租户无业务订阅，均可凭各自登录标识和密码进入相应管理范围。普通成员无法进入租户管理 | 管理平台登录测试，覆盖用户名和手机号（阶段 3/5） |
| AC-18 | 成员从 T1 移除后重新加入，原 AT 不可访问，原 RT 不可换发，T2 会话仍有效。租户恢复、产品重新启用或订阅重开同样不得复活受影响的旧凭证 | Web 与小程序刷新集成测试（阶段 3/5） |
| AC-19 | T1、T2 同时订阅 FORM。当前为 T1 的操作者请求检索或批量查询 T2 成员时，业务后端拒绝，且未向 IAM 发起 T2 查询 | 智能填报业务 API 端到端测试，检查下游调用记录（阶段 4/5） |
| AC-21 | 全局退出后，全部设备、租户及产品的旧 AT 不能访问，旧 RT 不能刷新，旧 SSO 不能静默登录 | 多设备、跨产品和并发退出测试（阶段 3/5） |
| AC-23 | 目标租户未加入、成员已禁用或移除、租户停用、产品未订阅或过期时，拒绝切换且原会话不变。成功切换后新旧 `sid` 可独立刷新、退出，新会话不延长绝对期限 | 业务 Web + BFF + IAM 联调，覆盖选项展示后授权变化（阶段 3/4/5） |

### 客户端登记专项验收（任务 2.5，阶段 5 回归）

- 在没有 `FORM` 的环境登记其他产品的 `WECHAT_MINI` 客户端，核对登记结果和登录时解析的产品。管理端切换到微信小程序时可选择全部业务产品。
- WEB 和 WECHAT_MINI 分别验证手填任一凭证字段返回 400 且不落库，包括指定 `iam-admin-web` 的请求。正常登记返回符合格式的业务标识，小程序响应不含 `client_secret`。
- 并发登记时标识互异。注入一次标识冲突，验证回滚重试后原记录不变，元数据无孤行。
- 使用返回的标识替换配置，确认操作命中原客户端。WEB 轮换后标识不变，新密钥可用、旧密钥失效，列表和日志均不含明文。小程序不得轮换 IAM 密钥。
- 验证新库和 V6 升级后均无客户端状态列，客户端启停路径已移除，登记及列表响应无 `status`。复测平台和租户管理登录、业务两端登录、授权码签发与兑换、微信绑定、本人查询、改密、退出和跨客户端隔离。
- 通过产品和订阅管理接口执行 AC-03、AC-18。产品停用期间禁止正常刷新、切换和签发业务凭证，重放已消费 RT 仍撤销对应 `sid`。产品恢复后，原来已停用的租户订阅仍不可用。

### 待讨论项（保留编号，不计入签收）

- **AC-20**　普通用户无强制改密要求。微信登录与本人在 Web 改密分开处理。待讨论的是兼具管理员角色的个人账号在管理端待改密期间，是否需要单列微信业务登录用例。暂不增加小程序强制改密步骤。
- **AC-22**　租户已订阅 FORM，单个成员是否可进入 FORM 由智能填报的本地策略决定。待讨论是否将“仅本产品拒绝、其他产品不受影响”列为业务侧联调用例。IAM 不增加成员级产品开关。

---

## 6. 风险清单与应对策略

| 风险项 | 影响 | 缓解措施 |
| --- | --- | --- |
| 细粒度锁替代 POC 全局锁（`6201`）后多 Key 并发变更引发死锁 | 状态更新失败或超时 | 多 Key 变更严格按 `state_key` 字典序加锁，严禁持锁做批量网络 IO，阶段 5 纳入高并发压测验证 |
| 浏览器多 Tab 页或弱网并发刷新导致合法 RT 被误判重放 | 用户频繁掉线 | Web 端全面采用 **BFF 机密客户端**并在 BFF 侧对同会话实施服务端锁（Single-Flight）；小程序客户端封装 Single-Flight 队列并记录重放诊断日志 |
| DB 异常回滚导致 `iam_auth_state_guard` 残留引起持续 `BLOCKED` | 账号或租户被误拦截 | 所有参数/业务校验严格前置到写 `guard` 之前；配套 `guard` 超时残留告警与平台管理员运维一键恢复/重试入口 |
| Redis 突发重启/清空引发业务端回源 `/internal/iam/auth-state` 惊群 | IAM 数据库连接被打满 | 业务侧（NestJS）实现进程内短时 Single-Flight 合并并发回源；IAM 侧对回源接口配置限流与指标监控，并做好 5 类 Key 的合理 TTL 规划 |
| 极端网络单边分区下登出/RT 重放 Outbox 异步补偿存在秒级延迟 | 极窄时间窗内旧 AT 未立即拦截 | 属业界标准权衡（正常直写毫秒级、Redis 宕机自动回源 PG 仍即时拒绝）；为 Outbox 积压配置严格告警与指数退避重试 |
| 多语言业务系统自行按规范接入导致校验漏项（如漏校 `aud` 或 `startsAt`） | 业务侧出现鉴权漏洞 | 冻结《IAM 跨语言接入规范》，强制所有新接入业务上线前跑通统一的跨语言 HTTP 黑盒安全验收脚本 |
| 小程序主体认证或 `getPhoneNumber` 权限、额度未就绪 | 该小程序首次绑定的真机联调受阻 | 阶段 0 核验首个样板，后续按 AppID 分别核验认证、权限与额度。服务端开发和自动化测试可先使用 Mock `PhoneVerifyProvider` |
