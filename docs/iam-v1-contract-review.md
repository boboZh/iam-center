# IAM V1 三份契约复核 · 2026-12-18

## WX-02 内网服务增量 · 2026-12-28

[OpenAPI 2.1.0](openapi-v1.yaml) 在 2.0.0 上新增 C07a 和 C07b，既有操作的字段与路径不变。V16 仅给刷新会话增加可空小程序绑定快照，不回填。意愿引用依据登录时绑定，投递按当前有效任职解析。按[交接说明](store-copilot-integration.md#工单-26-微信后台服务)核对请求模式、响应集合和服务授权。Store 在 WX-03 同步 17 个操作的消费子集，WX-05 完成真实联验。

## M2 产品管理员及实时核验复核 · 2026-12-27

- **接口版本**　[OpenAPI 2.0.0](openapi-v1.yaml) 增加必填的入企关系标识。1.0.0 的严格消费端无法直接接收新版目录。保留现有文件名和 URL，Store 在 M4 同步新版消费子集后再联合验证。

- **A1 与 C01**　V15 增加独立名单版本和按任期保留的管理员记录。名单变更与个人授权分别计数，成员移除同事务联撤。授权不变更订阅版本、成员版本、AT 或 Redis 五键。
- **C04 至 C06**　有效目录新增 membership_id，历史 batch 保持原形。核验按关系逐项返回已知八字段或 UNKNOWN 两字段。邀请依据按关系核对账号与产品，区分 200 null 与 404。服务指纹和来源复用已有登记，核验额度单配。详见[消费方接入与联签](store-copilot-integration.md)。

## M1 一次入企关系复核 · 2026-12-27

- **存储与升级**　V12 保留历史并撤销旧租户会话，V13 让 ACTIVE 与 DISABLED 共享一个名额，V14 限制会话归属。旧关系永久保留。账号与企业无法唯一指向任期，偏好、会话和邀请依据都须核对本次关系。见[升级检查](../server/README.md#v12-至-v15-成员关系升级)。
- **A1**　管理列表独立使用 AdminMembership。PATCH 与 DELETE 改为 memberships/{membership_id}，强制 expected_version。旧账号写路径下线。本人和旧内部批量结构保持不变。
- **C02、C03**　[固定样例](../deploy/clients/store-copilot/identity.example.json)涵盖业务与管理响应、五字段回源和两种拒绝状态。管理外部响应禁用两个关系字段，租户管理 AT 保留版本。成员键增加关系 ID。普通成员和业务会话必须返回 membershipId，BLOCKED 只允许状态和操作 ID。
- **发布依赖**　Store 核对身份、任期隔离、五键与回源后联合验收。联验须覆盖产品管理员联撤、C04 和新版定向依据。

**复核进展**　原报告的 10 项保留原编号。第 2、6、7、8 项已修订契约，第 1 项补充了回调地址的保存与验收规则。第 3 项暂缓增加切换时的 BFF 身份认证，第 4 项已统一保护态格式。第 5 项已拆分成功响应，并约束了客户端认证失败与刷新重放的错误组合。第 9 项已按客户端类型约束登记结果和列表资料。第 10 项已将检索响应的成员状态限定为 ACTIVE。尚未运行真实登录与授权流程。

依据[实施计划](../plan.md)、[需求定基稿](统一身份认证文档/统一身份认证与租户授权中心需求设计文档_V1.3.md)（文件名 V1.3，正文 V1.8）和[客户端注册与业务登录决策](../roadmap.md#客户端注册与业务登录决策)。普通员工密码按邀请专项规则由本人维护。验收按 AC-01～19、21、23，共 21 项。AC-20 的个人账号兼任管理员场景按 [Q2、Q5](open-questions.md) 不适用，AC-22 仍待讨论。

## 平台建号下线（2026-12-24）

移除 `POST /api/admin/accounts`，集合路径仅保留 GET。运维账号由数据库创建，按人分配用户名和密码，共用 PLATFORM_SUPER_ADMIN 角色。保留建租初始化、已有账号管理和历史审计。

## V1.8 多产品邀请 Q6、Q7

每次入企可同时选中多个产品。接受邀请即取得全部所选产品的基础访问资格，无需二次审批，也不依赖点击顺序。各产品首次识别该成员时按本次邀请幂等落实资格，保留预分配。员工后续增权、撤权、角色及数据范围变更由各产品后台管理。IAM 维护成员关系和产品管理员身份。产品自行管理业务角色和数据范围。未选产品仅建立企业成员关系。平台管理员在产品目录为每个产品配置默认 Web 客户端和 HTTPS 产品入口地址。客户端须为同产品已登记的 WEB，入口不再由部署配置维护。接受后复用本人 SSO 或由本次验码建立 INVITATION 会话。一次性上下文绑定该会话、账号、企业、产品、客户端和本次入企记录，5 分钟有效。业务 BFF 发起标准 OIDC 授权，仅该次请求覆盖最近租户，失败不自动换企业。沿用授权码兑换成功时更新最近租户的规则。核对 JOINED 响应中的逐项可用与不可用状态、主动点击、跨产品与跨会话隔离、兑换前偏好不变、V10 入企关联、V11 旧数据迁移及各产品幂等读取。业务数据接口仍可按本地权限返回 LOCAL_USER_NOT_AUTHORIZED。

## V1.6 账号隔离与邀请专项

- **每租户唯一管理员**　[建租接口](openapi-v1.yaml#L860)在同一事务中创建租户、唯一的 `TENANT_ADMIN` 专用账号和管理员成员关系，任一步失败全部回滚。个人账号不能提升为租户管理员。邀请接受流程只新建 `MEMBER` 关系。
- **约束位置**　[成员表](iam-v1.sql#L49)的部分唯一索引只约束同一账号在同一租户的未移除关系。服务端通过建租事务、成员写入限制及停用和移除保护保证管理员唯一。成员接口拒绝写入 `iam_role`，响应中的该字段只读。
- 取消平台角色写接口。存量字段保留但个人旧角色和管理令牌不得用于管理。专用管理账号只能进入对应入口。SSO 历史认证方式为 UNKNOWN，管理端必须重新验证密码。
- 本人响应新增 password_set，其他查询不暴露。专用账号密码非空。已移除旧 addMember 操作，邀请创建、重新生成仅当次返回链接，按租户与手机号约束 PENDING，接受幂等效果由事务和唯一键保证。
- 十项新操作使用既有错误结构和认证机制。Portal 发码不返回账号存在性，绑定用途与流程，重复消费拒绝。短信临时状态不进入跨语言授权键。真实网关待阶段 7 核对。双方式登录和密码管理由阶段 4 验收，企业邀请由阶段 5 验收。

## 认证与会话

### 1. 回调地址在 SAS 中的保存与读回

`https://app.example.com/callback?items=a,b` 是专门构造的测试样例。只有登记的回调地址本身包含类似的固定参数，才会遇到这一问题。项目没有要求传递 items。正常登录使用已登记的固定回调地址，登录后要返回的业务页面由 BFF 保存在本次登录事务中。

实测 SAS 1.4.8 默认参数映射器与行映射器按逗号拼接和拆分 [redirect_uris](iam-v1.sql#L129)。上述一条地址读回两项，无逗号和用 `%2C` 的对照组均原样返回。此测试只复现了登记值失真，没有发起授权或兑换，不能据此认定已绕过 [AC-12](../plan.md#L422)。

关联点是白名单是否忠实反映登记内容。若读回的片段被当作已登记地址，授权判断可能出错。本项与授权码重用、跨客户端兑换、PKCE 校验无直接关系。[登记](openapi-v1.yaml#L1333)与[替换配置](openapi-v1.yaml#L2453)已要求总长校验及无损读回。[AC-12 用例](iam-cross-language-integration-guide.md#L318)分别检查读回集合、未登记地址发起授权和兑换时替换回调地址。

### 2. 全局禁用和重新启用

[计划 AC-05](../plan.md#L415) 已明确全局禁用使全部既有会话失效。[刷新会话](iam-v1.sql#L201)记录签发时的版本快照，[账号表](iam-v1.sql#L17)保存当前账号版本，[SSO 表](iam-v1.sql#L304)单独保存登录时的账号版本。字段本身不会执行版本递增和会话撤销。

[账号启停接口](openapi-v1.yaml#L1830)和[接入规范](iam-cross-language-integration-guide.md#L32)已补充完整操作。举例而言，停用前版本为 7，停用时递增为 8，并撤销各端刷新会话和 SSO。恢复时保持版本 8，旧 AT、RT 和 SSO 均不得继续使用。此操作无需改动租户、成员或订阅版本。[待测用例](iam-cross-language-integration-guide.md#L325)包含重复停用、恢复及并发刷新和切换。

### 3. Web 切换中的客户端归属与调用方身份

[Web BFF](iam-cross-language-integration-guide.md#L24) 是为该 Web 应用办理登录、换令牌、刷新和切换的后端。例如智能填报由其 NestJS 后端承担。用户 AT 中的 `client_id` 表示令牌签发给哪个注册客户端。[切换接口](openapi-v1.yaml#L571)只要求 Bearer AT，单独核对其签发对象无法证明本次请求由该后端发出。

本期暂不为 Web 切换增加独立的 BFF 身份认证。IAM 仍须核验原会话、客户端归属与目标授权。若后续需要验证调用方，须协调 IAM 和已接入的 Web BFF 更新，保留小程序独立的调用规则。此次决定不影响 [Web 兑换与刷新](iam-cross-language-integration-guide.md#L28)已有的客户端认证。

## 数据格式及接口校验

### 4. BLOCKED 保护态格式已统一

JSON Schema 是描述 JSON 对象允许字段、类型、必填项和取值的规则。业务端用它检查 Redis 数据和回源应答。以停用成员为例，IAM 先记录拒绝意图，再把对应成员键置为 BLOCKED。数据库提交后发布最新状态及版本。处于保护窗口时业务端返回 503，防止读到旧授权。若发布失败，由补偿任务核对数据库和操作标识后恢复。

[计划 §4.1](../plan.md#L356)、[接入规范](iam-cross-language-integration-guide.md#L98)与 [OpenAPI](openapi-v1.yaml#L4593) 已统一。账号、租户、成员和订阅的保护态仅包含 `status=BLOCKED` 和 UUID 格式的 `operationId`，两项均必填。带版本或时间窗的保护态样例应被拒绝。恢复后再按非保护态规则校验版本和适用的时间窗。会话键仍仅有 ACTIVE 和 REVOKED 两种状态。

### 5. Web 兑换与刷新成功响应已拆分，已约束客户端认证失败与刷新重放

[授权码兑换](openapi-v1.yaml#L134)已经明确要求返回 ID Token。BFF 生成并保存随机 nonce，收到签名有效的 ID Token 后核对其中是否包含本次登录的 nonce，缺失或不一致不得建立会话。[tenant_fallback](iam-cross-language-integration-guide.md#L51) 只告诉页面“上次使用的租户已不可用，已自动进入另一个租户”，与身份校验无关。

同一个 [POST /oauth2/token](openapi-v1.yaml#L132) 的成功响应已拆为 [AuthorizationCodeTokens](openapi-v1.yaml#L3957) 和 [RefreshTokens](openapi-v1.yaml#L3965)。兑换必须返回 ID Token，刷新可省略。业务 Web 必须带两个租户字段，刷新时回退标志固定为 false。平台管理禁止两个租户字段，租户管理只带 tenant_id。

刷新也可携带 ID Token，因此两种成功响应可能相同。接口用 `anyOf` 覆盖两类合法响应。BFF 和验收测试须按[请求类型与原入口](iam-cross-language-integration-guide.md#L59)同时校验，防止缺字段的业务响应被当作管理端响应接受。[关联用例](iam-cross-language-integration-guide.md#L320)覆盖三种入口的兑换和刷新。

[错误响应](iam-cross-language-integration-guide.md#L306)中，401 只允许 `invalid_client` 与 `INVALID_CREDENTIALS`。400 中的 `REFRESH_REPLAY_DETECTED` 必须搭配 `invalid_grant`，其他授权失败仍可使用 `invalid_grant`。详见[回归测试](tests/test_oauth_token_errors.py)。

### 6. 字段说明

已清理 109 处重复的 ID Token 文案，按字段分别说明 [AT、RT 和 ID Token](openapi-v1.yaml#L4017)、[微信手机号授权码](openapi-v1.yaml#L521)、检索词等。已更正[密码重置](openapi-v1.yaml#L1896)和[账号资料](openapi-v1.yaml#L4190)的强制改密说明，阶段 8 仅保留专用管理账号的重置示例。

### 7. JWK 落库与公开响应

原 DDL 能保存含 JSON null 的公钥。[DDL](iam-v1.sql#L280)现要求检查结果明确为真，限制 kid、kty、n、e 的类型、内容和标识一致性。[JWKS](openapi-v1.yaml#L3915) 和数据库均排除私钥参数。结构检查不验证公私钥是否配对，[接入规范](iam-cross-language-integration-guide.md#L75)要求激活前试签验签，失败保留原签名密钥。

### 8. 接口输入与数据库边界

| 项目 | 修订后的规则 |
| --- | --- |
| [租户编码](openapi-v1.yaml#L3666)与[可用性预查](openapi-v1.yaml#L930) | 平台管理员必填编码。预查与创建共用输入规则，归一化后同时检查编码和派生用户名。预查不占号，创建冲突返回 409，停用不释放。见[AC-14](../plan.md#L424) |
| [租户名](openapi-v1.yaml#L922)及[产品](openapi-v1.yaml#L1162) | 租户名最多 100 字符，名称不得全为空白，业务产品编码排除 IAM_ADMIN |
| [客户端](openapi-v1.yaml#L4335)与[授权请求](openapi-v1.yaml#L101) | 业务标识固定 36 字符，管理端预置 iam-admin-web，名称 200，state 500，单个回调及序列化后的完整白名单各不超过 1000 |
| [订阅](openapi-v1.yaml#L2399)与[数据库期限](iam-v1.sql#L79) | UTC Unix 秒 0 至 253402300799，永久订阅截止为 null，非空截止晚于开始 |
| [邀请成员](openapi-v1.yaml#L3079) | 允许可选 +86 和空白，IAM 归一化后用 11 位数字查重 |

[写入前校验](iam-cross-language-integration-guide.md#L13)区分单字段 Schema 校验与服务端校验。组合长度、地址无损读回、时间先后等须由服务端在写入前检查，失败返回 400，不能留下 guard。

### 9. 客户端登记与可用性（2026-12-24 修订）

平台管理员调用 [POST /api/admin/clients](openapi-v1.yaml#L1249) 为任意业务产品登记 WEB 或 WECHAT_MINI 客户端，每个客户端只关联一个产品。登记请求禁止指定 client_id 和 client_secret。IAM 生成唯一的业务标识并在 client.client_id 返回，保留 iam-admin-web 给引导器。替换配置和轮换密钥保持标识不变。Web 登记成功时仅展示一次 `client_secret`，小程序响应禁止携带该字段。[Client](openapi-v1.yaml#L4353) 要求 Web 的微信 AppID 为 null，小程序必须提供产品、非空白 AppID，登记及替换请求须提交只写的 wechat_app_secret。列表中 iam-admin-web 的 product_id 必须为 null，业务 WEB 客户端必须关联产品。微信 AppSecret 仅加密入库，响应不含密钥、密文或引用。

[微信登录](openapi-v1.yaml#L439)根据登记确定产品并按 AppID 和 openid 识别账号。不同 AppID 分别通过[首次绑定](openapi-v1.yaml#L483)核验手机号，相同号码匹配同一已有账号。`unionid` 仅作扩展预留。登录与绑定请求均不能指定产品或直接提交微信身份。

服务端与 OpenAPI 均已移除 `PUT /api/admin/clients/{client_id}/status`，登记和列表中的客户端对象均不允许 `status`。保留 OAuth 机密客户端的 HTTP Basic 认证、配置替换和 Web 密钥轮换。[空库基线](iam-v1.sql#L179)和 [Flyway V7](../server/src/main/resources/db/migration/V7__drop_client_status.sql) 均已移除客户端状态列。

[产品启停](openapi-v1.yaml#L2205)影响所有相关租户，[订阅启停](openapi-v1.yaml#L2333)只影响指定租户的该产品。两端共用生效范围，产品恢复时仍保留已停用的订阅。管理客户端不受业务产品状态影响。[客户端契约测试](tests/test_client_registration.py)覆盖新响应、旧字段拒绝、启停路径移除，以及产品与订阅仍接受状态变更。

### 10. 检索、有效成员核验和批量回填

旧调用方的[按账号有效成员核验](openapi-v1.yaml#L3701)由 Q11 确认，按账号精确返回 `items`，每项只含账号 ID 与显示名。与展示接口独立，状态保护时整批失败。

[检索](openapi-v1.yaml#L2930)响应新增 membership_id，使用 [ActiveMember](openapi-v1.yaml#L5149)，仅允许 `member_status` 为 ACTIVE。服务端查询和分页计数仍须校验账号有效且成员关系未移除。[批量回填](openapi-v1.yaml#L2805)保留 [Member](openapi-v1.yaml#L4193)，允许 ACTIVE、DISABLED 和 REMOVED 三种状态。[回归测试](tests/test_member_responses.py)覆盖两个接口的状态约束。

## 已明确的业务边界

- [默认租户无本地权限](iam-cross-language-integration-guide.md#L49)时，业务数据接口返回 403，页面展示空状态、保留切换与退出。打开切换入口重新查询 IAM 候选，提交时再验目标，业务服务自行判断目标租户的本地权限。
- [仅手机号邀请成员](iam-cross-language-integration-guide.md#L287)指创建或复用 PERSONAL 时可省略称呼。个人账号无姓名时显示脱敏手机号，登录用户名留空。初始专用管理员使用系统生成的用户名。
- [账号](../plan.md#L192)和[产品](../plan.md#L204)均无删除操作，支持修改、停用和启用。成员禁用可恢复，移除保留历史，重入必须新建关系。

## 验证范围

[接入规范第 7 节](iam-cross-language-integration-guide.md#L308) 已列明 21 项签收标准对应的场景和预期，另含回源保护、建号展示、输入边界的检查。测试说明与实测结果分开记录。

- 首轮复核通过 OpenAPI 3.1 结构与重复键检查、116 组 Schema 样例。共 46 条路径、52 个操作，28 个稳定错误码覆盖计划基线。接入规范和 OpenAPI 中的五类状态定义一致。
- 第 5 项拆分后，使用 84 种响应字段组合分别校验两种请求和三个入口。504 次关联校验均符合预期，26 次接受、478 次拒绝。另有 27 组非法字段样例全部被拒绝。以上均为契约测试。
- PostgreSQL 16.16 隔离事务成功创建 18 张表，拒绝 38 组不合规公钥和 15 组非法输入，正常与边界样例可入库。事务回滚后确认测试 schema 不存在。
- 本次未部署 SQL、修改服务端代码或执行真实登录、SAS 数据库读写、密钥轮换、Redis 故障注入及跨端联调。
