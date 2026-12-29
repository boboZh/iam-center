# IAM 跨语言接入规范 · V2.1.0

2026-12-17 初版，2026-12-28 修订。适用于 IAM、Web BFF、小程序和业务资源服务器。HTTP 字段和鉴权方式见 [OpenAPI](openapi-v1.yaml)，PostgreSQL 基线见 [物理 DDL](iam-v1.sql)。时间均为 UTC Unix **秒**，禁止毫秒、浮点和数字字符串。UUID 使用小写带连字符形式。接口仅经 HTTPS，JSON 使用 UTF-8。成功直接返回定义的对象、数组或 204，失败返回稳定的 `code`、脱敏 `message` 和 `request_id`，OAuth 端点按下文处理。

## 1. 接入决策与信任边界

企业邀请和双方式登录接口见 [OpenAPI](openapi-v1.yaml)。已停用直接添加成员 POST，租户管理员使用 invitations。智能填报参考[提供方契约和联调配置](store-copilot-integration.md)。链接只手动分享，禁止记录完整手机号、链接、验证码及密码。待接受者不进入通讯录。产品自行按企业和本次入企关系落实权限，邀请回跳优先指定企业，产品不可用保留成员关系，不能回退其他企业。

业务 Portal 默认短信，也可用密码。LOGIN、ACCEPT_INVITATION、SET_PASSWORD、RESET_PASSWORD 限对应流程，不允许跨用。本人通过 /api/iam/me 的 password_set 区分首次设密与修改。凭证变更撤销全部会话后重新登录。管理 SSO 仅允许对应专用账号及 PASSWORD 认证。历史 UNKNOWN 必须重新登录。认证方式和短信 Redis 键仅 IAM 内部使用，业务 AT、五类授权状态和微信流程保持不变。

- SAS 负责 OIDC、一次性授权码与 PKCE。授权上下文持久化到 SAS 表，多实例共享。独立 RT 存储在同一事务中完成消费与轮换，SAS 不得落原始 RT。客户端通过注册行主键关联元数据，服务端从产品外键解析受众。仅管理客户端 `iam-admin-web` 不绑定业务产品，平台和租户管理分别核验专用账号类型及对应角色。
- 所有业务产品均可分别登记 Web 和小程序客户端。同一产品的各端共用产品启用状态和目标租户的订阅。停用产品影响所有租户，停用订阅仅影响该租户的该产品。客户端无独立启停。接入方须移除客户端启停调用以及对登记和列表中 `Client.status` 的依赖，继续校验 `client_id` 和 `client_type`。
- Web 采用同源 BFF 机密客户端，浏览器只持本域会话标识。小程序使用独立客户端和微信临时代码，不持 AppSecret。业务后端本地验签并查询授权状态，IAM 不接收门店、岗位或菜单权限。各语言独立实现，按第 7 节验收。
- 内部服务使用 mTLS 和来源白名单。IAM 验证证书链、有效期和登记的服务身份，从证书身份映射唯一产品。IAM 内网实例直接终止 TLS，只读取连接器验证的证书链，不接受转发头或静态服务令牌。外网不发布内部路径。服务身份、BFF 客户端凭证、用户 AT 和 Redis ACL 凭证不可互换。
- V1 邀请及手机号登录接受大陆 11 位数字，允许可选的 `+86` 前缀及号码前后、数字间的空白。IAM 先去空白和前缀，再校验 11 位数字，查重、匹配和存储使用相同标准值。用户名去首尾空白、转小写，禁纯 11 位数字。敏感响应使用 `Cache-Control: no-store`。密码、完整 Token、授权码、Cookie、微信凭证和密钥禁止进入日志或审计。

### 写入前校验

- 账号和产品支持创建、查询、修改、停用和启用，无删除操作。成员关系仍可软删除。租户名最多 100 个字符，业务产品编码不得使用管理受众 `IAM_ADMIN`。名称、客户端标识及小程序配置值不能全为空白。
- 业务登记请求禁止传入 `client_id` 和 `client_secret`。各环境保存登记响应中的 `client.client_id`（`cli_` 加去掉连字符的小写 UUID v4），授权、微信登录、刷新和管理操作按原值使用。轮换密钥不改变标识。WEB 登记和轮换时将仅展示一次的 `client_secret` 安全交给 BFF，小程序无此字段。平台管理员登记和替换小程序时须提交 wechat_app_id 和只写的 wechat_app_secret，响应不含微信密钥或密文。`client_name` 最多 200 个，授权请求的 `state` 最多 500 个。登记与替换回调白名单时，单个 URI 和按 SAS 持久化格式序列化后的整列都不得超过 1000 个字符。服务端应校验包含分隔符的总长并验证读回集合与登记值完全一致。默认逗号分隔映射无法无损保存含原始逗号的 URI，遇到这种值须拒绝写入，禁止静默拆分、截断或改写。
- 订阅开始和非空截止时间限 `0..253402300799`，对应 UTC 1970 年初至 9999 年末。截止须严格晚于开始，永久订阅的截止为 null。
- 以上校验在写入 guard 或修改数据前完成。一般输入错误返回 `400 INVALID_REQUEST`，回调错误返回 `400 INVALID_REDIRECT_URI`。OAuth 端点按第 6 节封装。JSON Schema 校验单字段，服务端另验组合长度、时间先后、注册归属和授权。

### 微信后台服务 C07

仅内网 mTLS 的 store-worker 可访问两项操作。请求、响应均为封闭 UTF-8 JSON。禁止重复键、查询参数、透传用户 AT 和重定向。按每个操作核对 allowlist 中的具体小程序 client_id，产品及 AppID 按登记确定。普通登录、JWT、目录、回源和按任职核验不含绑定信息。见[报文及失败处理](store-copilot-integration.md#工单-26-微信后台服务)和[正反样例](tests/fixtures/wechat-c07.json)。

- `POST /internal/iam/wechat/access-token` 只传 client_id。微信明确拒绝后才携带上次 token_version 作为 rejected_version，禁止强刷。版本相同合并再取，版本已变复用当前值。expires_in 为剩余整秒。
- `POST /internal/iam/tenants/{tenant_id}/wechat/recipients/resolve` 提交 client_id、互异的 1–200 个 membership_ids。意愿核对限定一人，另传 consent_session_ref。计算方法为 UTF-8 编码规范小写带连字符的 sid 文本，取 SHA-256 后编码为 64 位小写十六进制，不加引号和换行。核对有效会话、原登录快照与当前绑定。发送时省略引用，无需在线。
- 两种模式均核对 app_id 与请求 ID 集，忽略顺序。AVAILABLE 行必含 binding_id，只有发送模式还必须含 openid。核对模式出现 openid 即拒绝。UNAVAILABLE 只含 membership_id 和 status，不据此撤权。单行成功包须与请求模式联合校验。不得跨请求复用解析结果或在客户端暴露凭据与收件映射。

## 2. 登录、绑定与会话

### Web

BFF（Backend for Frontend）是服务于对应 Web 页面的后端。智能填报使用自己的 NestJS 后端，管理站点使用 `iam-admin-web`。BFF 保管客户端密钥和用户令牌，浏览器使用本站会话 Cookie。

1. BFF 的 `/auth/login` 创建服务端一次性事务，保存随机 state、nonce、code_verifier 和本站回跳位置。向 `/oauth2/authorize` 发送 `response_type=code`、注册的完整回调 URI 和 `code_challenge=BASE64URL(SHA256(ASCII(code_verifier)))`，去掉填充，仅 S256。业务请求 scope 为 `openid`，管理端为 `openid platform` 或 `openid tenant`，不可混用。管理 scope 只表达入口，IAM 另查角色。业务授权、SSO 复用、签码和兑换均须复核登记、关联产品启用状态和适用的租户授权。
2. Portal 页面建立预会话并注入 CSRF token，服务端保存原授权请求。业务只接受手机号，管理仅接受对应专用用户名和密码。登录返回 `next`。CONTINUE 恢复原请求，CHANGE_PASSWORD 仅允许本人凭旧密码改密。租户管理员直接进入唯一所属租户，多租户关系拒绝授权。CONFIRM_TENANT 仅兼容旧预会话，提交 tenant_id 时仍须核对唯一所属租户和管理员资格。完成前不签发授权码。回调 URI 非精确匹配时本地拒绝，禁止向其跳转。
3. BFF `/auth/callback` 校验并消费 state，以 HTTP Basic 和表单向 `/oauth2/token` 提交 code、原 redirect_uri 和 verifier。授权码兑换成功必须带 ID Token。BFF 校验其签名、iss、客户端受众、exp 和 sub，并把其中的 nonce 与第 1 步为本次登录保存的随机值比对。ID Token 缺失、nonce 缺失或不一致时不得建立登录会话。ID Token 不得用于 API。令牌只存服务端。管理站点用同样机制，路由前缀 `/bff/admin/`。
4. Portal Cookie 为 `__Host-iam`，各 BFF 使用独立本域 Cookie。均设 HttpOnly、Secure、SameSite=Lax、Path=/，不设 Domain，认证后轮换标识。所有基于 Cookie 的写操作含登录和退出校验 Origin 和会话绑定的 `X-CSRF-Token`，失败返回 403。SSO 空闲 8h、绝对 24h，复用时复核账号版本和状态。
5. 超级管理员账号仅由数据库运维维护，首次及后续换密均禁止走应用自助、强制改密和平台重置。初始租户专用管理员首次登录、其他具有管理角色的账号被重置密码后须在 Web 改密。个人账号通过本人短信核验首次设密或找回，平台不能重置个人密码，个人账号不能获授 IAM 管理角色。改密、重置、全局退出按下节撤销目标账号的全部会话，保留微信绑定。单次退出由 BFF 以 AT 撤销当前 sid，销毁本地会话，再顶层跳转 Portal 由同源受 CSRF 保护的 POST 清当前 SSO，停留在退出完成页。Portal Cookie 单独调用 logout 仅清当前 SSO。

### 全局停用与会话撤销

`PUT /api/admin/accounts/{account_id}/status` 将账号从 ACTIVE 改为 DISABLED 时，按第 4 节先保护账号状态，再在同一事务内更新状态、递增 `iam_account.account_token_version`、撤销目标账号全部刷新会话和 Web SSO、登记 Outbox。提交后发布账号和会话状态。相同状态重复提交不重复递增。改密、重置、全局退出执行相同的版本递增和会话撤销，保持账号原启停状态。清除当前浏览器可清理的目标会话 Cookie，其他设备依靠服务端撤销失效。

| 凭证 | 使用时核验 |
| --- | --- |
| 访问令牌 AT | 业务端和管理端校验令牌中的适用版本与当前状态，检查 sid。业务端见第 5 节 |
| 刷新令牌 RT | IAM 用令牌哈希定位 `iam_refresh_session`，对比该会话创建时的版本与当前权威值。业务会话核对账号、租户、成员和订阅四项，管理会话仅核对适用项 |
| Web 单点登录 SSO | Portal 单独校验 `iam_sso_session` 的撤销状态、双期限和账号版本，复用前还须确认账号有效 |

重新启用只恢复重新登录资格。不得回退版本、覆盖旧快照或清除撤销标记。并发刷新、切换和静默登录须与停用按相同的状态键协调，旧版本不得换发有效凭证。

### 微信与业务租户

- `POST /api/auth/wechat/login` 仅提交 client_id 与 wx.login 的 code。按 client_id 确认登记类型为 WECHAT_MINI 且关联产品已启用，由 IAM 按客户端及 AppID 解密已登记的 AppSecret 换取 openid。按 (WECHAT_MINI, app_id, openid) 查绑定，忽略 unionid。未绑定返回 409 UNBOUND_EXTERNAL_IDENTITY，含 binding_ticket 和 expires_in=300。Redis 私有记录绑定 client_id、product_code、app_id、openid。
- `POST /api/auth/wechat/bind` 只接收 binding_ticket 和 phone_code。原子消费一次，凭证失效或映射变化要求重新登录。服务端按当前 AppID 调用 getPhoneNumber 核验手机号。不同小程序的相同授权号码匹配同一已有 PERSONAL，未找到返回 403 ACCESS_DENIED 并提示联系管理员。同小程序内任一方向冲突返回 409 IDENTITY_CONFLICT。拒绝客户端传入明文手机号、openid 或 unionid。首次绑定和再次登录签发前复核注册与授权。微信不承担强制改密。
- 业务 Web 和微信排除专用账号。按产品筛选启用租户、ACTIVE 且未移除的本人关系和当前有效订阅。0 个返回 403 NO_AVAILABLE_TENANT，1 个自动进入，多个优先上次仍有效的同一入企关系，否则按 joined_at、tenant_id 升序取首个。历史选择失效时返回 tenant_fallback=true 提示，首次为 false。业务签发结果含 tenant_id、membership_id、membership_version 与 tenant_fallback。仅成功登录和切换更新 (account_id, product_id) 偏好，同产品跨端共享。刷新不更新。业务不发选租户凭证。
- 个人信息页标明当前租户。打开切换入口时重新请求 `GET /api/iam/me`，Web 经 BFF 代理。IAM 按已验证会话中的账号和产品重查上述候选，不读取业务本地权限。仅多个候选时允许选择，切换前提醒未保存修改。列表仅供展示。
- BFF `/auth/switch-tenant` 转发 AT 与唯一字段 target_tenant_id。IAM 从原会话取账号、客户端和产品，复核客户端登记、产品启用状态及来源和目标的租户授权。目标无权返回 403，原会话和偏好不变。成功签发独立 sid 和双 Token，沿用原绝对期限，原 sid 可独立刷新和退出。BFF 成功后原子切换并递增上下文版本，旧标签写入携带的版本不符时拒绝并提示重载。清空旧租户缓存，重载档案、角色和数据。
- `tenant_fallback` 仅用于提示上次关系已不可用且系统自动回退，即使重入后选中同一企业也按失效处理。首次登录、沿用有效偏好、刷新和主动切换均为 false。本地业务无权限不触发 IAM 回退。业务数据接口返回 `403 LOCAL_USER_NOT_AUTHORIZED`，页面显示无业务数据的空状态，保留个人信息、切换与退出入口。

### 刷新

Web BFF 的 `/auth/refresh` 使用 Basic 和 refresh_token grant，小程序用 `/api/auth/refresh`，本地安全存储双 Token。每 sid 同时只允许一次刷新，多实例 BFF 共享锁并复读最新结果。RT 使用 256 位随机值，仅存 SHA-256 小写十六进制哈希。默认空闲 7 天，绝对 30 天。保留历史哈希至会话终态。结果不明时禁止盲重发原 RT。

IAM 按 state_key 排序加锁，先复核客户端登记、类型和 RT 归属。已消费的 RT 即使在产品停用期间也触发重放撤销，独立提交整条 sid 撤销并发布后再报错。小程序在产品停用期间提交未消费的 RT，返回 403 ACCESS_DENIED 且不消费。正常轮换须复核 guard、期限、角色、业务产品和订阅、其他适用状态及创建时版本快照，通过后才消费旧 RT 并插入新哈希。空闲截止不超过绝对期限，快照不更新。

### Web 兑换与刷新成功响应

`POST /oauth2/token` 共用一个地址。HTTP 200 必须同时符合下表中请求类型和入口对应的两个 Schema。先按发出的 `grant_type` 选列，再按原授权事务或原会话记录的入口选行。所有结果都必须含 `access_token`、`refresh_token`、`expires_in` 和 `token_type=Bearer`。

| 入口及对应 Schema | 授权码兑换 `AuthorizationCodeTokens` | 刷新 `RefreshTokens` |
| --- | --- | --- |
| 业务 Web `BusinessWebTokens` | 必填 `id_token`、`tenant_id`、`membership_id`、`membership_version`、`tenant_fallback` | `id_token` 可选，必填原 `tenant_id`、`membership_id`、`membership_version` 和 `tenant_fallback=false` |
| 平台管理 `PlatformAdminTokens` | 必填 `id_token`，禁止两个租户字段 | `id_token` 可选，禁止两个租户字段 |
| 租户管理 `TenantAdminTokens` | 必填 `id_token` 和 `tenant_id`，禁止 `tenant_fallback` | `id_token` 可选，必填原 `tenant_id`，禁止 `tenant_fallback` |

业务 Web、微信登录与绑定、刷新、切换成功均校验响应与已验签 AT 的企业、关系 ID 和关系版本一致。管理端的两种响应都禁止 membership_id 和 membership_version。租户管理 AT 仍保留 membership_version，两个管理入口的 AT 都不含 membership_id。ID Token 仅用于本人认证。参考[固定样例](../deploy/clients/store-copilot/identity.example.json)，示例令牌仅为占位文本。

响应可省略 `scope`。返回时须与原入口的 scope 集合一致，顺序不限。BFF 不得根据响应字段反推入口或请求类型。例如只含四个基础字段的结果可用于平台管理刷新，业务兑换收到同一结果必须拒绝。校验失败时不得建立或更新会话，也不得自动重发旧 RT。

## 3. Access Token

只信任固定配置的 issuer 和其 `/.well-known/jwks.json`。通过 `/.well-known/openid-configuration` 校验部署配置。限定 alg=RS256、非空 kid 和对应 RSA 公钥，未知 kid 限频刷新一次，仍未知则拒绝。只发布 ACTIVE 与 VERIFY_ONLY 公钥，旧密钥覆盖全部有效令牌后退役。禁止依令牌内 URL 取钥。

公钥的 `kid` 必须与表中标识一致且非空白，`kty` 为 RSA，`n` 和 `e` 为非空的无填充 Base64urlUInt 字符串。入库及公开响应均禁止 `d`、`p`、`q`、`dp`、`dq`、`qi`、`oth`、`k`。激活前由 IAM 解码并构造公钥，用对应私钥试签并以该公钥验签。任一步失败均不得发布或替换原 ACTIVE 密钥。数据库和 Schema 只检查结构。

| 范围 | 必校声明 |
| --- | --- |
| 全部 | iss 精确匹配，sub 为账号 UUID，sid 为会话 UUID，jti 为非空唯一字符串，iat、exp 为秒，client_id 为注册标识，client_type 为 WEB 或 WECHAT_MINI，account_token_version 为正整数 |
| 业务 | aud 严格等于本产品单元素数组，如 `["FORM"]`，另需 tenant_id、membership_id 两个 UUID 和 tenant_version、membership_version、entitlement_version |
| 平台管理 | aud 为 `["IAM_ADMIN"]`，client_id 为 iam-admin-web，WEB，禁止租户、成员、订阅声明，实时查 platform_role |
| 租户管理 | 同管理受众和客户端，必须有 tenant_id、tenant_version、membership_version，禁止 entitlement_version，实时核对 TENANT_ADMIN 专用账号及其在唯一所属租户的有效管理员关系 |

验签后检查原始 JSON 类型，aud 标量、空数组、多元素、错误值均拒绝。版本为 1 至 9007199254740991 的整数。要求 iat ≤ now < exp，若存在 nbf 则 now ≥ nbf。exp 取 iat+1800、空闲截止、绝对截止及适用的非空订阅截止最小值。签发前再次校验，禁止签发已过期令牌。管理接口校验账号、sid 和适用的租户、成员版本。平台角色授撤接口已移除，成员响应中的 iam_role 只读，提交此字段更新成员会返回 400 INVALID_REQUEST。历史个人角色无管理权限。租户管理员限本租户成员管理，禁止重置他人密码。

## 4. Redis 与回源

禁止读取旧二段成员键或按账号猜测关系。旧凭证重新登录。Store 采用按关系的实时核验和邀请依据，保留的账号接口不得用于新版授权。详见[固定样例](../deploy/clients/store-copilot/identity.example.json)。

使用独立产品只读 ACL（如 form_auth_reader），仅 GET/MGET。一次 MGET 按下表顺序读取 JSON 字符串。A=sub，T=tenant_id，M=membership_id，P=配置的产品码，S=sid，花括号为占位符。禁止访问 SSO、短信、绑定、限流或其他产品订阅，禁止写、Lua 和管理命令。

| Key | Schema / 回源字段 | 正常 TTL |
| --- | --- | --- |
| `iam:account:ver:{A}` | account | 7–30 天 |
| `iam:tenant:{T}` | tenant | 7–30 天 |
| `iam:membership:{A}:{T}:{M}` | membership | 7 天 |
| `iam:entitlement:{T}:{P}` | entitlement | 7–30 天，仅本产品后缀 |
| `iam:session:state:{S}` | session | ACTIVE 为绝对剩余时间加 1h，REVOKED 为绝对剩余时间与 1h 较小者，非正时清理 |

UUID 必须是规范小写字符串，拒绝额外字段、重复键和字符串形式的版本。前四类 BLOCKED 为独立拒绝分支，仅含 status 和 operationId，不设过期。禁止把未来生效折算为 DISABLED。产品启停时同步保护并更新所有关联订阅的版本。产品停用时 entitlement 的 status 为 DISABLED，恢复后取租户原有订阅状态，仍须检查时间窗。订阅单独变更只更新该租户和产品的授权状态。以下 JSON Schema 的每个 `$defs` 独立校验对应值，根对象校验完整回源响应。启用 UUID 格式校验。

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["account", "tenant", "membership", "entitlement", "session"],
  "properties": {
    "account": {"$ref": "#/$defs/account"},
    "tenant": {"$ref": "#/$defs/tenant"},
    "membership": {"$ref": "#/$defs/membership"},
    "entitlement": {"$ref": "#/$defs/entitlement"},
    "session": {"$ref": "#/$defs/session"}
  },
  "$defs": {
    "account": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "version"],
          "properties": {
            "status": {"type": "string", "enum": ["ACTIVE", "DISABLED"]},
            "version": {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
          }
        },
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "operationId"],
          "properties": {
            "status": {"type": "string", "enum": ["BLOCKED"]},
            "operationId": {"type": "string", "minLength": 1, "format": "uuid"}
          }
        }
      ]
    },
    "tenant": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "version"],
          "properties": {
            "status": {"type": "string", "enum": ["ACTIVE", "DISABLED"]},
            "version": {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
          }
        },
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "operationId"],
          "properties": {
            "status": {"type": "string", "enum": ["BLOCKED"]},
            "operationId": {"type": "string", "minLength": 1, "format": "uuid"}
          }
        }
      ]
    },
    "membership": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "version", "membershipId"],
          "properties": {
            "membershipId": {"type": "string", "format": "uuid", "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
            "status": {"type": "string", "enum": ["ACTIVE", "DISABLED", "REMOVED"]},
            "version": {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
          }
        },
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "operationId"],
          "properties": {
            "status": {"type": "string", "enum": ["BLOCKED"]},
            "operationId": {"type": "string", "minLength": 1, "format": "uuid"}
          }
        }
      ]
    },
    "entitlement": {
      "oneOf": [
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "version", "startsAt", "expiresAt"],
          "properties": {
            "status": {"type": "string", "enum": ["ACTIVE", "DISABLED"]},
            "version": {"type": "integer", "minimum": 1, "maximum": 9007199254740991},
            "startsAt": {"type": "integer", "minimum": 0, "maximum": 253402300799},
            "expiresAt": {"anyOf": [{"type": "integer", "minimum": 0, "maximum": 253402300799}, {"type": "null"}]}
          }
        },
        {
          "type": "object",
          "additionalProperties": false,
          "required": ["status", "operationId"],
          "properties": {
            "status": {"type": "string", "enum": ["BLOCKED"]},
            "operationId": {"type": "string", "minLength": 1, "format": "uuid"}
          }
        }
      ]
    },
    "session": {
      "type": "object",
      "additionalProperties": false,
      "required": ["status", "idleExpiresAt", "absoluteExpiresAt", "membershipId"],
      "properties": {
        "membershipId": {"type": "string", "format": "uuid", "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"},
        "status": {"type": "string", "enum": ["ACTIVE", "REVOKED"]},
        "idleExpiresAt": {"type": "integer", "minimum": 0, "maximum": 9007199254740991},
        "absoluteExpiresAt": {"type": "integer", "minimum": 0, "maximum": 9007199254740991}
      }
    }
  }
}
```

### 回源协议

`POST /internal/iam/auth-state` 使用 mTLS，Content-Type 为 application/json。保留 POC 的驼峰字段。请求只取已验签上下文，例如以下 FORM 会话。

```json
{"accountId":"11111111-1111-4111-8111-111111111111","tenantId":"22222222-2222-4222-8222-222222222222","membershipId":"44444444-4444-4444-8444-444444444444","productCode":"FORM","sid":"33333333-3333-4333-8333-333333333333"}
```

IAM 比对服务产品、账号、租户、入企关系及 sid 的持久化归属，同一 PostgreSQL 快照读取五项并合入 guard。归属不匹配返回 404 AUTH_CONTEXT_NOT_FOUND，服务产品越权返回 403。200 只代表读取成功，仍须执行第 5 节。响应示例以 now=1800000000 为准。

```json
{
  "account":{"status":"ACTIVE","version":2},
  "tenant":{"status":"ACTIVE","version":1},
  "membership":{"status":"ACTIVE","version":4,"membershipId":"44444444-4444-4444-8444-444444444444"},
  "entitlement":{"status":"ACTIVE","version":7,"startsAt":1800000000,"expiresAt":null},
  "session":{"status":"ACTIVE","membershipId":"44444444-4444-4444-8444-444444444444","idleExpiresAt":1800604800,"absoluteExpiresAt":1802592000}
}
```

IAM 用 RECOVER_SET 条件回填，尊重更新的版本、BLOCKED 和 REVOKED，禁止旧快照覆盖拒绝状态。Redis 不可用时仍返回权威状态并登记 Outbox。账号、租户、成员或订阅授权变更前先持久化 guard，再对相应键设 BLOCKED，业务变更与 Outbox 同事务，提交后按 operationId 条件发布。恢复任务重读数据库，禁止直接删除保护键。退出及重放撤销在提交后直写并由 Outbox 补偿，单边网络分区可能有短暂延迟，监控积压与最老 guard。

## 5. 业务守卫与成员协同

```text
c = verify_signature_and_claims(AT, configuredIssuer, [configuredProduct])
keys = keys_in_table_order(c.sub, c.tenant_id, c.membership_id, configuredProduct, c.sid)
s = parse(MGET(keys))
if any observed BLOCKED: deny 503 AUTH_STATE_UNAVAILABLE
if observed session REVOKED: deny 401 SESSION_REVOKED
if read failed or any missing or schema invalid:
    s = singleFlight(keys, POST /internal/iam/auth-state)
    if HTTP 404 AUTH_CONTEXT_NOT_FOUND: deny 401 SESSION_REVOKED
    if HTTP != 200 or schema invalid: deny 503 AUTH_STATE_UNAVAILABLE
now = floor(UTC_seconds())
if now >= c.exp: deny 401 TOKEN_EXPIRED
if any BLOCKED: deny 503 AUTH_STATE_UNAVAILABLE
if s.membership.membershipId != c.membership_id or s.session.membershipId != c.membership_id:
    deny without falling back to account lookup
if session.status != ACTIVE or now >= idleExpiresAt or now >= absoluteExpiresAt:
    deny 401 SESSION_REVOKED
for (row, claim, prefix, inactive) in [
    (account, account_token_version, ACCOUNT, ACCOUNT_DISABLED),
    (tenant, tenant_version, TENANT, TENANT_DISABLED),
    (membership, membership_version, MEMBERSHIP, MEMBERSHIP_REVOKED)]:
    if s[row].status != ACTIVE: deny 401 inactive
    if s[row].version != c[claim]: deny 401 prefix + "_VERSION_MISMATCH"
e = s.entitlement
if e.status != ACTIVE or now < e.startsAt or (e.expiresAt != null and now >= e.expiresAt):
    deny 403 PRODUCT_NOT_SUBSCRIBED
if e.version != c.entitlement_version: deny 401 ENTITLEMENT_VERSION_MISMATCH
identity = verify_active_membership(c.tenant_id, c.membership_id, c.sub, c.membership_version)
profile = find_or_create_without_permissions(key=(c.tenant_id, c.membership_id), account_id=c.sub)
if not locally_allowed(profile, identity, action, resource): deny 403 LOCAL_USER_NOT_AUTHORIZED
return UserContext(c.sub, c.tenant_id, c.membership_id, configuredProduct, c.client_id, c.client_type, c.sid)
```

合并仅限进程内同一组键的在途回源，禁止缓存放行结论或混用两份快照。业务数据 HTTP、AI 和 SSE 入口共用上述守卫。读写删均从 UserContext 限定租户，禁止使用请求体或查询参数指定操作者或替换当前租户。业务档案按 (tenant_id, membership_id) 幂等建档，保留账号和姓名快照，保留预绑定权限，首位登录无自动提权。

本人身份、候选租户、切换和退出按第 2 节各自的会话与授权规则处理，无需当前租户的本地业务权限。这些入口不得返回业务数据，Web 写操作仍须校验 CSRF。

目录和旧账号接口共用 `/internal/iam/tenants/{tenant_id}/members`。业务后端在检索和批量查询前先校验本人本地权限，路径只取已验证当前租户。定向邀请授权依据仅供业务后端为已验证的当前账号落实基础访问时查询，见[定向邀请接续](#定向邀请接续)。即使两租户都订阅 FORM，也要在调用 IAM 前拒绝跨租户请求。IAM 复核服务身份、产品、租户和订阅窗口，失败拒绝，记录脱敏审计并限流。

- GET 支持 keyword、page（从 1 开始）、size（默认 20，上限 100）。仅有效账号与有效成员，姓名可匹配 member_name 或 display_name，手机号仅全号或后四位，不做任意子串匹配。
- POST 追加 `/batch`，正文 `{"account_ids":["11111111-1111-4111-8111-111111111111"]}`。1–200 个不同 UUID，返回数组，按 account_id 关联，不依赖顺序。每账号优先未移除行，否则按 removed_at、joined_at、id 降序选最近一条历史，忽略非本租户成员。member_status 只描述成员关系，账号停用时仍可能为 ACTIVE，不能据此确认可分配资格。GET 比 batch 多 membership_id。共有字段为 account_id、display_name（优先非空 member_name）、phone_masked、member_status。
- POST 追加 `/active-batch`，不带查询参数。正文同 `/batch`，租户和账号 ID 均用标准小写 UUID。返回 `{"items":[{"account_id":"11111111-1111-4111-8111-111111111111","display_name":"张三"}]}`。仅包含所请求的本租户有效个人成员，优先租户称呼，无匹配时返回空数组。按账号 ID 精确比对，不依赖顺序，不缓存。账号或成员停用、已移除、专用管理员、非本租户及未知账号均不命中。
- 旧版调用方在新增、恢复权限或扩大管辖前核验目标成员并执行本地权限规则。Store 新版使用下述按关系核验。核验只反映查询时点，不证明入企批次。租户、产品订阅或目标成员及账号处于状态保护中时整批返回 503 AUTH_STATE_UNAVAILABLE，不返回部分结果。未命中、超时、限流、异常响应均不得作为授权依据，允许单独撤权。
- 展示资料仅在业务独立 Redis 以 `biz:iam_profile:{tenant_id}:{membership_id}` 缓存 3–5 分钟，禁止用于授权。租户管理员在公共管理平台手动分享邀请，员工确认加入后复用已有账号不得重置密码。移除永久保留原关系与邀请，重新接受新邀请产生全新关系，版本从 1 开始。禁用仍占位，恢复后须重新登录。每个租户只有一名专用管理员，不可停用、移除或跨租。个人账号不可提升为 IAM 租户专用管理员。
- 创建租户时平台管理员必填租户名称和编码，IAM 在建租事务中同时写入租户、唯一的 `TENANT_ADMIN` 专用账号及其管理员关系。用户名为 `{tenant_code}_admin`，编码归一化后永久不可改。日常用户用手机号创建或复用 PERSONAL，仅供业务使用，业务通讯录排除专用管理账号。平台不提供独立建号 API。运维人员各自使用数据库创建的 PLATFORM 账号和 PLATFORM_SUPER_ADMIN 角色。新建个人账号时若未提供全局姓名，IAM 将脱敏手机号（如 `138****1234`）写入 `display_name`，登录字段 `username` 留空。页面姓名位置优先显示本租户 `member_name`，再使用全局展示名。租户称呼不写入全局资料，已有账号的展示名保持不变。

### 按关系实时核验

五键通过后，涉及产品身份、业务资格的操作还须执行 `POST /internal/iam/tenants/{tenant_id}/memberships/verify`。按已验证企业、证书产品直读主库。无查询参数，JSON 仅含 membership_ids，按 1–200 个互异标准小写 UUID 分批。目标无需在线。每次预览、提交、任务执行分别核验。锁等待过长或事务重试须重查，不跨请求缓存肯定结果。

1. 收齐各批 items，按 membership_id 关联，顺序任意。已知行必须有 membership_id、account_id、display_name、membership_status、account_status、membership_version、product_admin、admin_version。未知、外租户或非个人仅有 membership_id 和 membership_status=UNKNOWN。缺项、重复、多项、UNKNOWN 或映射冲突阻断依赖该结果的操作，Store 报 503 MEMBERSHIP_UNCONFIRMED，不能部分授予。
2. 操作者账号、关系和关系版本与 AT 一致。目标匹配本地企业和账号。账号与关系均 ACTIVE 才看 product_admin。true 仅提供一个可选内置角色，明确选中后方可行权。提交撤销后的下一次核验立即生效。撤权或版本变动使原管理上下文失效。false 保留独立业务授权。DISABLED 暂停资格，仅明确 REMOVED 才终止原关系授权，保留历史与未结工作。
3. 内网固定 HTTPS 地址并验证主机、CA 和服务证书，禁跟重定向。核验单独按服务定额。429 透传等待时间，内部核验限流映射 503，用户检索限流保留 429。服务认证失败、保护、超时或坏包按 503 AUTH_STATE_UNAVAILABLE 保留记录。IAM_TIMEOUT_MS 设计基准 3000 ms，默认不重试。幂等查询仅连接错误或 503 可在原预算内退避 100–300 ms 重试一次，遵守 Retry-After。

## 6. 稳定错误码与调用方处理

| HTTP | code | 处理 |
| --- | --- | --- |
| 400 | INVALID_REQUEST、INVALID_REDIRECT_URI、INVALID_PKCE、INVALID_AUTH_STATE_REQUEST | 修正输入或配置，不自动重试 |
| 401 | INVALID_CREDENTIALS、INVALID_TOKEN | 拒绝无效凭证，重新认证 |
| 401 | TOKEN_EXPIRED | 仅此情形允许合并刷新一次，失败清会话，禁止盲重放非幂等写 |
| 401 | SESSION_REVOKED、REFRESH_REPLAY_DETECTED、ACCOUNT_DISABLED、ACCOUNT_VERSION_MISMATCH | 清当前会话，重新认证 |
| 401 | TENANT_DISABLED、TENANT_VERSION_MISMATCH、MEMBERSHIP_REVOKED、MEMBERSHIP_VERSION_MISMATCH、ENTITLEMENT_VERSION_MISMATCH | 当前凭证失效，重新认证进入有效租户 |
| 403 | PRODUCT_NOT_SUBSCRIBED、NO_AVAILABLE_TENANT | 订阅窗口无效或无候选，提示联系管理员 |
| 403 | LOCAL_USER_NOT_AUTHORIZED、FORBIDDEN_ADMIN_SCOPE、ACCESS_DENIED | 本地权限不足、管理越权或其他拒绝，不刷新 |
| 404 | NOT_FOUND、AUTH_CONTEXT_NOT_FOUND | 资源不存在，回源上下文缺失按会话失效处理 |
| 404 | MEMBERSHIP_NOT_FOUND | 本次邀请依据不可用，重新核验关系，禁止推断离企 |
| 409 | UNBOUND_EXTERNAL_IDENTITY | 使用一次性凭证发起手机号授权 |
| 409 | IDENTITY_CONFLICT、RESOURCE_CONFLICT | 联系管理员解除绑定或解决唯一性、状态冲突 |
| 429 | RATE_LIMITED | 按 Retry-After 秒数退避 |
| 503 | AUTH_STATE_UNAVAILABLE | 拒绝访问，仅幂等请求可有限退避重试 |

`POST /oauth2/token` 的 400 和 401 响应均包含标准字段 `error` 和扩展字段 `code`。HTTP 401 仅表示机密客户端认证失败，固定返回 `invalid_client` 和 `INVALID_CREDENTIALS`。Web 刷新令牌重放返回 HTTP 400、`invalid_grant` 和 `REFRESH_REPLAY_DETECTED`。仅凭 `invalid_grant` 无法判定重放。授权跳转错误核对 state。小程序重放返回 HTTP 401。登录失败按账号与 IP 分别计数，绑定按 app_id 和 openid 计数，敏感操作限流前置。成功、拒绝、限流和重放均独立审计。

## 7. HTTP 黑盒验收矩阵

联调准备同一 PERSONAL 在 T1、T2 的不同角色、另一账号、两个产品、同一管理客户端的两类入口、可推进时钟和可控 Redis/回源故障。通过实际 HTTP 响应、下游调用记录、Cookie 与新旧令牌可用性判断。每项从独立初态开始。

| 场景 | 操作与预期 |
| --- | --- |
| AC-01 默认租户 | Web、微信分别覆盖 0、1、多个候选。0 返回 403，1 自动进入，多时首次按 joined_at 升序，同时间取较小 tenant_id。切 T2 后同产品另一端进入 T2，另一产品偏好不变。历史租户失效后自动回退并提示。仅该场景 tenant_fallback 为 true |
| AC-01、AC-16 本地权限 | IAM 选中 T1，T1 无本地权限而 T2 有。T1 数据请求返回 403，页面无业务数据，仍可获取最新候选并切到 T2。T2 按本地权限加载，不残留 T1 数据 |
| AC-23 切换 | 打开切换入口时验证实际查询了最新候选。分别在列出后移除或禁用成员、停用租户、停用或到期订阅，并测试未加入的目标。提交得 403，来源会话与偏好不变。成功时新旧 sid 可独立刷新和退出，绝对截止相同，旧标签写被拒绝 |
| AC-06 微信 | 不同 AppID 首次各自返回 409，同一手机号分别绑定同一账号。无目标产品订阅时拒绝绑定。再登无需手机号，解绑仅影响所选身份。无需微信开放平台，unionid 仅预留。错误客户端类型、伪造身份、未建号、绑定期间注册映射变化、300 秒到期和重复消费均拒绝，双向冲突 409 |
| AC-12 回调白名单 | 注册及替换后从持久层读回，逐项核对白名单，合法地址可授权。包含分隔符的地址必须无损往返或在保存前明确拒绝。未登记地址不能收到授权码，兑换时替换原地址也必须失败 |
| AC-12 授权码与 Cookie | 并发兑换同一码仅一次成功，跨客户端、缺 S256、错误 verifier 均失败。state 错误、缺 ID Token、nonce 缺失或错配均不建会话。拒绝跨站写和缺 CSRF 的写请求，浏览器拿不到 AT/RT |
| Web 兑换与刷新响应 | 三个入口分别兑换、刷新，按第 2 节表格同时校验请求类型和入口。兑换缺 ID Token 必须拒绝，刷新有无 ID Token 均可。逐项删除必填租户字段、添加禁止字段、返回错配 scope、刷新时变更租户或标记回退，均不得建立或更新会话 |
| AC-13 密钥 | 轮换前分别验证缺字段、JSON null、空白 kid、标识不一致、非法 n/e 和不匹配的密钥对不能激活，原密钥仍可签发。多实例轮换窗口内新旧有效令牌均通过，退役后旧钥被拒绝。JWKS 只发布公钥，逐项排查私钥参数 |
| AC-07、AC-16 验签 | 错误算法、签名、iss、未来 nbf、缺声明、标量、空数组、多值、错误 aud 及管理 AT 访问业务均 401。业务 AT 不能访问管理接口。篡改操作者、租户和产品参数不能改变可信身份 |
| AC-02、AC-03 产品 | T1 多产品分别验证本地权限、订阅开始前一秒拒绝、等于开始通过、等于截止拒绝和永久订阅。停用 T1 的 FORM 订阅后，T1 两端均不可用，T2 和 T1 的其他产品不受影响。全局停用 FORM 后，所有租户的 Web 和小程序均无法登录、刷新或切换进入 FORM，管理端仍可登录 |
| AC-04、AC-18 恢复 | 分别禁用再恢复成员、移除后重新邀请并接受、停用再恢复租户、停用再重开订阅、全局停用再启用产品。产品恢复时，原先停用的订阅保持停用。原 AT 不可访问、原 RT 不可刷新，重新登录可签发新凭证。局部变更不影响 T2 或无关产品 |
| AC-05 全局停用 | 多租户、多产品、Web 与微信同时登录。全局停用时账号版本递增，全部刷新会话和 SSO 撤销。重复停用不再递增。恢复后旧 AT、RT、SSO 仍失败，新登录成功。并发刷新、切换不能保留可用的旧版本凭证 |
| AC-05、AC-14 改密 | 自助改密、强制改密和平台重置后，全部旧 AT、RT、SSO 失效，微信绑定保留。超级管理员账号改密和重置接口均返回 403，其他管理员重置须在 Web 改密，新员工无初始密码，平台重置个人账号返回 403。不得授予个人管理角色 |
| AC-15、AC-21 会话 | 分别推进至 AT 过期、7 天空闲和 30 天绝对截止，校验切换不延长绝对期限。多标签刷新仅一次。持续刷新使会话有效，在最早 RT 到期后运行清理任务，须保留其哈希，重放时撤销整个 sid。另测产品停用期间提交未消费 RT 不得轮换，重放已消费 RT 仍撤销对应 sid。单次退出不静默重登，全局退出与并发刷新、切换后所有端旧 AT、RT、SSO 均不可用 |
| AC-14 租户编码与管理员保护 | 平台管理员手填编码，验证 ` SHjd ` 规范为 `shjd` 并预览 `shjd_admin`。非法或保留编码返回 400。编码或用户名被占用时预查返回 `available=false`，创建返回 409。并发同码只成功一次，停用不释放，更名不改码。验证租户与初始管理员原子提交或一起回滚，初次登录强制改密。专用管理员不能跨租、移除或进业务。租户管理员不能跨租管理或重置他人密码。验证不得提升个人账号，成员启停、移除及全局账号操作后仍只有原专用管理员 |
| AC-16、AC-17 账号隔离 | 平台专用账号无需租户，租户专用管理员无需订阅。个人账号不能管理，即使旧角色未清理。管理账号不能用于产品，管理 AT、RT 及 SSO 必须校验入口。 |
| AC-08、AC-16 档案 | 检索预绑定的档案保留原有权限，未预绑定的成员首次并发登录仅建一档，默认 403，首位登录不自动提权 |
| AC-09、AC-10 成员检索与回填 | 缺服务凭证、未订阅、任意手机号子串检索均拒绝。检索排除全局或成员停用及软删除。batch 覆盖 ACTIVE、DISABLED、REMOVED，离职后实时拒绝访问，仍可回填历史姓名和状态。混合批次只返回当前租户成员，201 项拒绝 |
| Q11 有效成员核验 | 同一账号全局停用后，batch 可返回 ACTIVE，active-batch 不再返回。当前租户的账号或成员处于授权保护时整批 503，无部分结果。独立停权不受影响 |
| AC-11、AC-19 隔离 | T1、T2 均订阅同一产品。T1 用户请求检索或批查 T2 时业务后端拒绝，向 IAM 查询 T2 的次数为零。验证跨租户读、写、删均拒绝，切换后数据接口和 SSE 使用新租户权限 |
| 回源与保护态 | 分别改变四层版本，旧 AT、RT 均失败。逐一删键、破坏 JSON、断 Redis，验证同组并发只回源一次。伪造 sid 归属拒绝，BLOCKED 不放行，双故障 503，恢复后撤销态不被覆盖 |
| 建号与展示 | 通过成员流程新建 PERSONAL，未设置全局姓名时展示脱敏手机号。用带 +86 和空白的同一号码在另一租户加成员，复用原账号及密码。租户称呼仅在本租户生效，清除后回退到全局展示名 |
| 写入边界 | 验证名称全空白、管理受众保留字、长度上限及超长一位、回调序列化总长、时间越界与截止不晚于开始。非法值返回约定的 400，业务表和 guard 不变。账号、产品均无删除入口 |

## 定向邀请接续

1. 平台管理员在产品目录为每个产品配置默认 Web 客户端和 HTTPS 产品入口地址。客户端须为同产品已登记的 WEB，入口不再由部署配置维护。接受后复用本人 SSO 或由本次验码建立 INVITATION 会话。每个可用产品各有一个一次性上下文，绑定该会话、账号、受邀企业、产品、客户端、邀请和本次入企关系 ID，5 分钟有效。业务 BFF 发起标准 OIDC 授权，仅该次请求覆盖最近租户，失败不自动换企业。沿用授权码兑换成功时更新最近租户的规则。配置项为 `iam.invitation.entries.<产品编码>.url` 与 `client-id`，入口不含凭证、查询串或片段，须与该客户端某条回调同源，不能用回调本身作入口。无入口、登记不匹配或服务不可用，保留成员并返回 UNAVAILABLE / ACCESS_DENIED。订阅或产品失效返回 UNAVAILABLE / PRODUCT_NOT_SUBSCRIBED。
2. 邀请链接为 IAM 的 `/invite#invitation_token=…`。Portal 清除片段，使用同源 GET /api/auth/portal-context 与 X-Portal-Page: invitation 获取 CSRF 及身份状态（ANONYMOUS 或 SIGNED_IN）。没有有效身份时建立五分钟邀请预会话。已登录身份不匹配先退出切换。预览返回 products 数组，仅包含名称、编码和入口状态。接受成功返回 JOINED、tenant_id 和 products。未选产品时数组为空。每项独立为 OPEN_PRODUCT 或 UNAVAILABLE。前者返回 entry_url 与 invitation_context，用户点击后才打开该产品。Portal 将 invitation_context 放入入口 URL 片段 `#invitation_context=…`，产品页面立即清除片段，同源交给 BFF。上下文是随机关联号，不包含邀请凭证，不能单独登录，禁止记录。
3. BFF 为该次请求独立生成 state、nonce 和 PKCE，向 /oauth2/authorize 附加 invitation_context，禁止丢弃或失败后以普通登录重试。IAM 原子消费 Redis 上下文并复核本人、当前入企记录、客户端、产品和订阅，失败结束本次流程。普通登录和其他标签页不受影响。授权码兑换后更新偏好，产品落实失败不会回滚入企或已完成的兑换。
4. 每次入企可同时选中多个产品。接受邀请即取得全部所选产品的基础访问资格，无需二次审批，也不依赖点击顺序。各产品首次识别该成员时按本次邀请幂等落实资格，保留预分配。员工后续增权、撤权、角色及数据范围变更由各产品后台管理。IAM 维护成员关系和产品管理员身份。产品自行管理业务角色和数据范围。未选产品仅建立企业成员关系。从已验证身份取租户和关系，按既有 mTLS 和来源白名单调用 `GET /internal/iam/tenants/{tenant_id}/memberships/{membership_id}/invitation-grant`，无查询参数和请求体。核对 membership_id、account_id，仅 invitation_id 可空。404 MEMBERSHIP_NOT_FOUND 时重验关系，禁止推断离企。返回 invitation_id 为 UUID 时，在产品本地事务中以 (tenant_id, membership_id) 建档，按本次关系和 invitation_id 去重并落实基础资格与预分配。各受邀产品收到的是同一个邀请 ID，共用存储时去重键必须包含产品。失败回滚本地事务，可重新查询重试。已经处理过的邀请不得重新覆盖后续主动撤权。null 表示没有当前定向授权依据，继续使用产品本地策略。该查询不消费记录，不能替代实时鉴权。禁止缓存为永久访问权。业务数据权限不足仍由产品返回 LOCAL_USER_NOT_AUTHORIZED。
