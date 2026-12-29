# IAM Center V1 业务流程与字段实现指南

2026-12-27 修订 · 面向后端、前端、业务系统接入和测试。Web 和微信小程序共用产品及租户订阅的授权规则，客户端没有独立启停开关。

**按任务阅读**　[开户与登记](#开户与登记) · [订阅与取消](#订阅与取消) · [Web 登录](#web-登录) · [微信绑定](#微信绑定) · [默认租户与切换](#默认租户与切换) · [启停与撤权](#启停与撤权) · [会话与密码](#会话与密码) · [业务鉴权与协同](#业务鉴权与协同) · [联调脚本](#联调脚本) · [数据库字段索引](#数据库字段索引) · [接口字段索引](#接口字段索引) · [响应对象字典](#响应对象字典)

依据[需求正文 V1.8](统一身份认证文档/统一身份认证与租户授权中心需求设计文档_V1.3.md)、[实施计划 §§1–5](../plan.md)、[登录决策](../roadmap.md#客户端注册与业务登录决策)、[OpenAPI](openapi-v1.yaml)、[PostgreSQL 16 基线](iam-v1.sql)、[跨语言接入规范](iam-cross-language-integration-guide.md)和[契约复核](iam-v1-contract-review.md)。业务多租户按登录决策自动进入，租户管理按[Q4、Q5](open-questions.md)直接进入唯一所属租户，异常多租户关系拒绝授权。个人账号使用短信自助找回密码。AC-20 涉及的个人账号兼任管理员场景不适用，AC-22 仍待讨论。

## 开户与登记

以 FORM 为例。平台先建产品、登记客户端、开租户并订阅。租户管理员随后邀请员工确认加入，业务管理员可预配本地权限。账号已存在、已绑定微信、租户已订阅，三者都不能单独证明用户能读业务数据。

| 入口 | 登录标识与 scope | 每次授权必须查的关系 | AT 受众 |
|---|---|---|---|
| 平台管理 | 专用用户名，`openid platform` | PLATFORM 启用且有 platform_role，无租户要求 | `["IAM_ADMIN"]` |
| 租户管理 | 专用用户名，`openid tenant` | TENANT_ADMIN 账号、租户、成员均有效且 iam_role=TENANT_ADMIN，无订阅要求 | `["IAM_ADMIN"]` |
| 业务 Web / 微信 | PERSONAL 手机号或已绑微信，Web 为 `openid` | 客户端登记与类型匹配，产品、账号和租户启用，成员和订阅有效，业务端另查本地权限 | 如 `["FORM"]` |

所有管理请求校验管理 AT、sid、适用版本和实时角色。下文管理路径省略 `/api/admin`。当前租户管理员通过 `GET /tenants/{tenant_id}/members` 查看成员，通过 `PATCH` 和 `DELETE /tenants/{tenant_id}/memberships/{membership_id}` 更新和移除成员，通过 `/tenants/{tenant_id}/invitations` 及其子路径管理邀请。通过 `/tenants/{tenant_id}/subscribed-products` 及其管理员名单子路径管理产品管理员。路径租户必须等于令牌租户。其他管理路径用平台入口，PLATFORM_AUDITOR 只读审计，禁止应用内授撤管理角色。PERSONAL 的历史管理角色不提供权限。

### 平台引导、产品和客户端

1. 引导器从外置凭证初始化 `iam-admin-web`、首个 PLATFORM 超管和 ACTIVE 签名密钥。专用账号有 username、无 phone，初始 `must_change_password=true`，须先由数据库运维换密并清除此标记，禁止进入应用改密流程。只有管理客户端可无 product_id。普通注册接口只登记业务客户端。
2. [建产品](#createproduct)写 `iam_product(id,product_code,product_name,status)`。id 为生成的 UUID，对外称 product_id。编码唯一、符合 `^[A-Z][A-Z0-9_]{0,31}$`，保留 IAM_ADMIN。名称非空白，初始 ACTIVE。更名、启停和配置入口用 [PATCH](#updateproduct)，无改码或删除入口。登记 WEB 后在产品目录成对保存 default_web_client_id 和 entry_url，两项同时传 null 清空，省略则保留。保存和邀请接续时均核对同产品 WEB 及入口与回调同源。
3. [登记客户端](#registerclient)按 product_id 查产品。同一事务插入 `oauth2_registered_client` 和 `iam_client_metadata`。请求不得携带 client_id 或 client_secret，否则返回 400。IAM 以 cli_ 加去掉连字符的小写 UUID v4 生成公开 client_id，由 sas_client_identifier 唯一索引兜底。冲突时回滚并重新生成，禁止覆盖已有记录。两类客户端均从响应 client.client_id 取得标识。client_name 最多 200 字符。扩展表主外键 registered_client_id 指向 SAS 内部 id。业务受众用扩展表 product_id 关联产品得到，不能由调用方临时指定。
4. WEB 要求至少一个互异的 redirect_uris，单条和含分隔符的整列均 ≤1000 字符。按默认 SAS 映射拒绝原始逗号，回读集合须一致。配置 Basic、授权码与刷新、S256、openid。登记和轮换时分别用安全随机数生成器生成 32 字节，按无填充 Base64URL 编码为 client_secret。IAM 仅存单向哈希，明文一次交 BFF。扩展表三个微信字段为 NULL。
5. WECHAT_MINI 要求非空白 wechat_app_id、wechat_app_secret，密钥仅加密入库，替换时重新提交，不回显。所有业务产品都可登记小程序。返回 client，无 client_secret。两类都记录 client_type，按客户端类型隔离授权入口，禁止小程序走 Web 兑换。
6. [替换配置](#configureclient)按原类型整组替换白名单或微信 AppID 和 AppSecret，不变更产品或类型。[轮换密钥](#rotateclientsecret)仅限 WEB，新密钥只展示一次。两项操作都沿用原 client_id。客户端没有独立启停开关，登记响应和列表均不含客户端状态。

### 租户和初始管理员

[POST /tenants](#createtenant) 由平台管理员填写租户名称和编码，例如 `{"tenant_name":"上海京东科技有限公司","tenant_code":"shjd"}`。名称为 1–100 字符且非全空白。编码创建后永久不可改，停用不释放。租户 ID 仍由系统生成。

1. 前后端均去掉编码首尾空白，仅允许 2–20 位 ASCII 字母和数字，首位为字母，统一转小写，拒绝 admin、system、platform、iam、root。缺失、非法或保留编码返回 400 INVALID_REQUEST。
2. 表单提示编码不可改，实时只读预览 `shjd_admin`。失焦且本地校验通过时[检查可用性](#checktenantcodeavailability)。修改输入后清除旧结果，忽略过期响应。预查不预留编码。
3. 创建时服务端独立校验，在事务内复查全局编码和派生用户名（含停用记录）。每个租户只有一名 IAM 租户专用管理员。以下三行由建租事务同时写入，任一失败全部回滚。编码或用户名已占用，包括并发写入触发对应唯一约束，返回 409 RESOURCE_CONFLICT，提示管理员换码，不自动改码。

| 写入表 | 字段赋值与约束 |
|---|---|
| iam_tenant | tenant_id UUID 主键，tenant_code 唯一且匹配 `^[a-z][a-z0-9]{1,19}$`，触发器禁止修改。tenant_name、status=ACTIVE、tenant_version=1 |
| iam_account | account_id UUID，username 为 `{tenant_code}_admin`，phone、platform_role 为空，account_type=TENANT_ADMIN，display_name 可取该用户名，password_hash 存独立随机密码的强哈希，must_change_password=true，status=ACTIVE，account_token_version=1 |
| iam_account_tenant | id UUID，关联上述两个 ID，iam_role=TENANT_ADMIN、status=ACTIVE、membership_version=1、joined_at=当前时间、removed_at=NULL |

提交成功只在响应展示一次 `tenant, account_id, username, initial_password`。关闭凭证后清除密码，平台可为响应中的 tenant 配置订阅或跳过。租户与账号的 created_at、updated_at 初始为 now()，更新时由服务维护 updated_at。[更名](#renametenant)只改 tenant_name 和更新时间，不升版本。租户管理员可先改密、管理成员。平台可稍后开通业务。

### 个人建号、加入和离职

运维人员由数据库分别创建 PLATFORM 账号，共用 PLATFORM_SUPER_ADMIN 角色，使用独立用户名和密码。企业通过 [邀请接口](openapi-v1.yaml#L3053) 接纳员工，已下线直接添加和员工初始密码。

1. 租户专用管理员按标准化手机号创建邀请，可指定称呼并多选有效订阅产品。使用 target_product_ids，空数组或省略表示仅入企。创建与重发整批校验，重发保留选择和顺序。默认 7 天，租户与手机号仅一条待接受记录。新建前锁定并过期旧记录。重新生成须在事务内撤销旧记录。链接手动发送，仅存摘要。
2. Portal 从 URL 片段取凭证并清除片段。预览仅展示企业、脱敏号码、受邀产品列表、入口状态与期限。只有匹配的个人身份或绑定该邀请的 ACCEPT_INVITATION 验码并明确确认后，才能入企。打开邀请时由服务端比对完整号码。号码不一致时展示当前账号与受邀手机号的脱敏值，无手机号时单独提示。两者均以「退出当前账号，以受邀手机号验证加入」替代确认按钮，退出后保留邀请并重新预览。禁用账号、禁用成员或无效邀请拒绝。
3. 事务内锁定邀请并复核期限，复用原个人账号或新建无密码 PERSONAL，缺省展示名为脱敏手机号。首次或重入均插入新的 MEMBER，版本为 1，写入 join_invitation_id 和同事务加入审计。旧 REMOVED 记录及其来源永久保留。原密码和微信绑定保留。条件更新为 ACCEPTED，竞争失败回滚，不重复签发。
4. 未选产品仅加入企业。确认前展示所选产品和入口可用状态。确认后由员工点击任一可用入口，每项仅限本次受邀企业和对应产品，不能使用其他企业的登录偏好。任一产品不可用不影响入企和其他产品。授权码兑换成功才更新该产品的偏好，失败不回退其他企业。各产品独立落实资格，已处理的邀请不得覆盖后续撤权。
5. 每次入企可同时选中多个产品。接受邀请即取得全部所选产品的基础访问资格，无需二次审批，也不依赖点击顺序。各产品首次识别该成员时按本次邀请幂等落实资格，保留预分配。员工后续增权、撤权、角色及数据范围变更由各产品后台管理。IAM 维护成员关系和产品管理员身份。产品自行管理业务角色和数据范围。未选产品仅建立企业成员关系。通过 [定向邀请接续](iam-cross-language-integration-guide.md#定向邀请接续)读取当前 join_invitation_id，已处理的邀请不得覆盖产品后续撤权。

管理列表 AdminMembership 在本人 Membership 之外必含 membership_id、membership_version 和 admin_candidate。按 joined_at 降序、关系 ID 升序排列。仅未受保护、启用的在职个人可作候选。旧页面按账号提交的写接口已下线。禁用和恢复保留关系 ID，改称呼、重复同状态不递增版本。移除前展示 [IAM-10 确认提示](../../store-copilot/docs/product-admin-changes.md#iam-10-移除员工二次确认)，默认取消，不调用业务交接接口。

[修改成员](#updatemember)至少传一项。member_name 传 null 清除，展示回退到 display_name。status 只收 ACTIVE、DISABLED。提交 iam_role 返回 400 INVALID_REQUEST，不应用同一请求里的其他修改。[移除](#removemember)写 REMOVED 和 removed_at，数据库要求两者同时成立。保留映射、操作快照和偏好，离职待办由业务端交接。平台专用账号不得入租，租户专用管理员不得跨租或移除。全局账号只可[更名](#renameaccount)、启停，不改手机号、不删除。

**产品管理员**　租户专用管理员可在有效订阅下指定多名个人成员或清空名单。临时停用账号、成员、产品或订阅保留原授权，恢复后按实时资格重新判断。正式移除按产品顺序同事务撤销该关系的全部保留授权，涵盖停订产品。重入不继承。产品管理员不获得 IAM 管理入口，受邀也不会自动成为管理员。

**唯一管理员保护**　只有建租事务可以创建租户管理员。个人账号不能提升为 IAM 租户专用管理员。停用专用账号、停用其成员关系或移除该管理员均返回 409 RESOURCE_CONFLICT。禁用账号、禁用或移除成员前按固定顺序锁定账号和租户，确保专用账号和成员关系均为 ACTIVE、removed_at 为空且 iam_role=TENANT_ADMIN。并发事务须在锁内复查，不能只依赖前端禁用按钮。

## 订阅与取消

平台用 [GET 订阅列表](#subscriptions)查当前值，再用 [PUT 单个产品](#subscribe)写整份配置。路径 `/api/admin/tenants/{tenant_id}/subscriptions/{product_id}` 使用两个 UUID。组合购买逐产品操作，V1 无一键原子套餐、支付或自动续费契约。首次开通时 `expected_version` 传 0，修改时传打开表单时读到的 `entitlement_version`。下表的停用、恢复示例接续限期开通示例。

| 意图 | 请求 JSON 示例 | 生效结果 |
|---|---|---|
| 永久开通 | `{"expected_version":0,"status":"ACTIVE","starts_at":1800000000,"expires_at":null}` | 从开始秒起长期有效 |
| 限期或预约 | `{"expected_version":0,"status":"ACTIVE","starts_at":1800000000,"expires_at":1802592000}` | 开始含、截止不含 |
| 到期不续 | 保持上述截止，或 PUT 新的有效截止 | 到点自然拒绝，无需调度任务改状态 |
| 立即取消 | `{"expected_version":1,"status":"DISABLED","starts_at":1800000000,"expires_at":1802592000}` | 保留本次原窗口，立即停止该租户该产品 |
| 恢复或续期 | `{"expected_version":2,"status":"ACTIVE","starts_at":1800000000,"expires_at":1805184000}` | 重算有效期，已撤权的旧会话仍失效 |

1. 四字段都必传。`expected_version` 为 0–9007199254740991 的 JSON 整数。时间为 UTC Unix 整秒，范围 0–253402300799，非空截止严格晚于开始。拒绝毫秒、浮点、字符串和倒序，返回 400 INVALID_REQUEST，不能先写保护记录。
2. 检查租户和产品存在，锁定对应授权键。按 `iam_tenant_subscription UNIQUE(tenant_id,product_id)` 定位订阅，id 为 UUID，时间转 timestamptz。在准备和写入事务中核对版本。仅在订阅不存在时允许传 0，新行版本为 1。已有行须匹配当前版本，状态或窗口变更时版本加一，值相同时保持原版本。200 Subscription 与列表项均包含 `entitlement_version`。即使内容相同，旧版本仍返回 409 RESOURCE_CONFLICT。版本已达上限时也拒绝变更。发生冲突后重新读取，管理员核对后再操作，禁止直接套用新版本重试。
3. 依[撤权协议](#启停与撤权)发布有效状态。保留 startsAt、expiresAt，未来生效仍存 ACTIVE。产品全局停用时，所有租户的该产品均拒绝访问。产品状态变化递增全部关联订阅版本。缓存 status 在产品停用时为 DISABLED，产品重新启用后取各租户原有的订阅状态。与并发新增订阅协调，避免漏发。
4. 例如 T1 停用 FORM 订阅，T1 的 Web 和微信小程序都不能使用 FORM。T1 的另一产品、T2 的 FORM 和 T1 管理入口不受影响。T1 的 FORM 旧 RT 不能通过续期拿到新版本。若唯一租户失效，下次业务登录返回 403。

## Web 登录

管理入口仅复用同类型专用账号的 PASSWORD 会话。SSO 新增 authentication_method，历史行及未标记写入为 UNKNOWN，必须重新验密才能用于管理。SMS_CODE 和 INVITATION 仅限业务。账号类型不匹配时重新登录对应入口。旧个人管理会话在管理请求、授权、签发和刷新处失效。

四类验证码按标准化手机号、用途、服务端流程标识绑定，邀请另绑定具体邀请 ID。Portal 写请求校验 Origin、Cookie 和 CSRF。过期、重复、错误或超限失效统一 401 INVALID_CREDENTIALS。限额返回 429 和 Retry-After，依赖故障返回 503 AUTH_STATE_UNAVAILABLE。Redis 只存短期摘要、尝试次数和限额。日志、审计不记录明文手机号、验证码或邀请凭证。本人 GET /api/iam/me 返回 password_set。

1. 浏览器访问业务 BFF `/auth/login`，管理 BFF 使用 `/bff/admin/` 路由前缀。BFF 在服务端保存一次性 state、nonce、code_verifier 和站内回跳位置。重定向到[授权端点](#authorize)，使用 S256，challenge 为 verifier 的 ASCII 字节做 SHA-256 后无填充 Base64url 编码。IAM 按 client_id 核对 WEB 登记、精确回调白名单和入口，业务入口还须检查关联产品已启用，非法回调本地拒绝，绝不向该地址跳转。
2. Portal 保存原授权请求。已有 SSO 用 Cookie 哈希查 `iam_sso_session.session_hash`，复核 account_id、account_token_version、revoked_at、idle_expires_at、absolute_expires_at。有效则按入口重新查权，更新 last_seen_at 及空闲截止，空闲 8 小时、绝对 24 小时。无有效登录态则创建预会话，注入 CSRF。
3. 业务入口默认短信，凭 LOGIN 码调用 /api/auth/login/sms，无账号不建号。密码[登录](#login)只交 identifier 和 password。业务按标准化手机号匹配，管理仅按去首尾空白并转小写的 username 匹配。username 唯一，最长 64，禁纯 11 位数字。核对 status 和 password_hash，按账号与 IP 限流。无密码拒绝，沿用 bcrypt，禁止静默截断。凭据错误 401 INVALID_CREDENTIALS。成功响应按下表推进。

| next | 前端动作 | IAM 的签发条件 |
|---|---|---|
| CHANGE_PASSWORD | 提交[旧密码和新密码](#changepassword) | 完成前不发管理授权码，成功后重新登录 |
| CONFIRM_TENANT | 仅兼容旧预会话，向[确认接口](#confirmtenant)提交 tenant_id | 新登录不产生此步骤。确认时复核专用账号与唯一所属租户，不匹配或多租户关系均拒绝，204 后继续原请求 |
| CONTINUE | 恢复原授权请求 | 平台查角色，业务执行下文默认租户算法，租户管理查有效管理员关系 |

4. SAS 持久化 `oauth2_authorization` 的 registered_client_id、principal_name、authorized_scopes、state、authorization_code_value、签发与截止时间。attributes 保存 PKCE、nonce、sid 及适用租户上下文。租户会话绑定 membership_id 与 membership_version，兑换前重新比较两者，定向邀请还需复核原始邀请依据。302 带 code 和原 state 返回。BFF 消费本次 state，用 Basic 和表单向[兑换接口](#exchange)提交原 URI、code、verifier。签码和兑换时均在客户端共享锁内复核登记、回调和适用的产品与租户授权。兑换时锁定授权行，校验归属、期限、PKCE 和一次性，在同一事务完成消费、授权复查与会话落库。
5. BFF 按原请求和入口核对响应。校验 ID Token 签名、iss、客户端受众、exp、sub 和本次 nonce，缺失或错配拒绝建会话。API 只用 AT。BFF 保存双令牌，浏览器只拿本站会话 Cookie。Portal 的 `__Host-iam` 与各 BFF Cookie 独立，HttpOnly、Secure、SameSite=Lax、Path=/，无 Domain。认证后轮换标识，Cookie 写操作校验 Origin 和会话绑定的 X-CSRF-Token。

| Web 成功响应 | 业务 | 平台管理 | 租户管理 |
|---|---|---|---|
| 兑换必有 id_token，刷新可省 | 必有 tenant_id、membership_id、membership_version、tenant_fallback | 禁止租户、关系与回退字段 | 必有 tenant_id，禁止 tenant_fallback 及两个关系字段 |
| 刷新 | 原租户与原关系，回退标志 false | 维持平台入口 | 原租户 |
| scope 如返回 | openid | openid platform | openid tenant |

均必有 access_token、refresh_token、token_type=Bearer、expires_in。scope 比集合。建议把业务偏好写入放到兑换成功的签发事务，避免仅打开授权页就改偏好。

## 微信绑定

1. 小程序调用 wx.login()，把 `{"client_id":"cli_8f392ab7e6414d56a703128bcf912530","code":"<临时代码>"}` 发给[微信登录](#wechatlogin)。IAM 确认客户端已登记为 WECHAT_MINI，按登记关系确定产品并确认其已启用，用登记的 AppID 和按需解密的 AppSecret 向微信换 openid。查 `iam_external_identity(provider='WECHAT_MINI',app_id,openid)`。命中则取 account_id 进入业务租户判定，跳过手机号授权。
2. 未绑定返回 409 UNBOUND_EXTERNAL_IDENTITY、message、request_id、binding_ticket、expires_in=300。IAM 私有 Redis 保存 client_id、product_code、app_id、openid。建议使用随机票据的摘要作键，附配置指纹以识别引用变化，设置 300 秒 TTL。禁止业务 Redis 账号读取。
3. 用户同意手机号授权后，[绑定](#wechatbind)只交 binding_ticket、phone_code。IAM 用 Redis 脚本检查期限并原子消费凭证。过期、重用、映射变化或失效均重新发起登录。IAM 调 getPhoneNumber，标准化返回号码，匹配已有 PERSONAL。找不到账号时返回 403 ACCESS_DENIED 并提示联系管理员。不同 AppID 分别核验同一手机号时，绑定同一账号，各自检查所属产品订阅。不得用客户端提交的明文手机号、openid、unionid 建号或合并账号。
4. 签发前再次读取注册映射、账号与产品授权。微信调用在事务外。签发事务复核已绑定行或取首绑插入的 id，以 wechat_binding_id 随会话和最近租户一起提交。刷新和切企沿用原值。身份表主键 id UUID，保存 account_id、provider、app_id、openid、created_at、updated_at，unionid 可空且不参与关联。唯一键 `(provider,app_id,openid)` 防同微信绑多人，`(provider,app_id,account_id)` 防同人绑多个同应用身份，并发冲突返回 409 IDENTITY_CONFLICT。成功返回 BusinessTokens。
5. 平台[查绑定摘要](#identities)，核验归属后按 account_id 和 identity_id [解绑](#unbind)，建议带双条件删除身份行，避免跨账号操作。下次登录该小程序时重新绑定，其他 AppID 的绑定不受影响。改密保留绑定。契约未规定解绑自动撤销既有 sid，需全端退出时使用全局撤销流程。微信不承接强制改密。

## 默认租户与切换

**业务登录候选查询建议**　先核对客户端登记及类型，从注册关系取得 product_id。下方 p.status 表示产品状态。以下参数由 IAM 绑定，:now 为统一时钟的 timestamptz，不能取请求体中的身份。仅用于业务入口。

```sql
SELECT t.tenant_id, t.tenant_name, t.tenant_code, m.id AS membership_id, m.joined_at,
       a.account_token_version, t.tenant_version, m.membership_version,
       s.entitlement_version, s.expires_at
FROM iam_account a
JOIN iam_account_tenant m ON m.account_id = a.account_id
JOIN iam_tenant t ON t.tenant_id = m.tenant_id
JOIN iam_tenant_subscription s ON s.tenant_id = t.tenant_id
JOIN iam_product p ON p.id = s.product_id
WHERE a.account_id = :account_id AND a.account_type = 'PERSONAL'
  AND a.status = 'ACTIVE' AND t.status = 'ACTIVE'
  AND m.status = 'ACTIVE' AND m.removed_at IS NULL
  AND p.id = :product_id AND p.status = 'ACTIVE'
  AND s.status = 'ACTIVE' AND s.starts_at <= :now
  AND (s.expires_at IS NULL OR :now < s.expires_at)
ORDER BY m.joined_at, t.tenant_id
```

读取 `iam_recent_tenant`，主键 (account_id,product_id)，外键 (membership_id,account_id,tenant_id) 指向成员关系，须按关系 ID 匹配候选。候选为空则 403 NO_AVAILABLE_TENANT，不写偏好。有候选时按下表处理，单候选也检查旧偏好是否失效。

| 最近记录 | 进入租户 | tenant_fallback |
|---|---|---|
| 无 | 排序第一项 | false |
| 在候选内 | 最近租户 | false |
| 已不可用 | 排序第一项，页面提示改选 | true |

业务 Web、首次绑定、微信再登录共用逻辑。仅成功登录和切换 UPSERT tenant_id、membership_id、updated_at，跨端共享、按产品隔离。刷新不改偏好。业务本地无权限时保留当前租户并展示空状态，允许查看本人、切换和退出。

**主动切换**

1. 个人页显示当前租户，打开入口重新[读取本人](#me)，取 account_id、display_name、tenant_id、tenants。平台租户为空且列表为空。业务有多个候选才展示选择，提示未保存修改。本人[产品](#productsfortenant)和[成员关系](#mymembership)接口须校验本人对路径租户的访问资格。
2. Web 经 BFF `/auth/switch-tenant`，小程序携业务 AT，向[切换接口](#switchtenant)只提交 target_tenant_id。当前契约认证为 Bearer AT，未要求额外 BFF Basic。IAM 从原 sid 取得账号、客户端和产品，复核原会话期限与版本、客户端登记及归属、产品启用状态，再复查目标租户、成员和订阅，不能信任旧列表或接受替换账号和产品。
3. 来源有效但目标失权返回 403，原上下文和偏好不变。来源已撤销按凭证失效处理。成功创建新 sid，写目标版本、双令牌和偏好，绝对截止沿用原值，tenant_fallback=false。原 sid 保持独立刷新、退出能力。
4. BFF 原子替换当前令牌并增加上下文版本，拒绝旧标签携旧版本的写操作。小程序成功后替换本地凭证。两端丢弃旧租户缓存、过期异步响应，重建 SSE，重新加载档案、权限和数据。目标本地无权返回 403 LOCAL_USER_NOT_AUTHORIZED，不自动换回。

## 启停与撤权

下表中 A、T、M、P、S 分别为账号 UUID、租户 UUID、入企关系 UUID、产品编码、会话 UUID。前四种版本均从 1 起，范围至 9007199254740991。AT 看当前版本，RT 看建会话快照。恢复后不得倒退版本。

| 动作 | 数据库写入 | Redis 键与影响 |
|---|---|---|
| [全局停用](#setaccountstatus) | iam_account.status 改 DISABLED，account_token_version 加一，撤销全部刷新会话和 SSO。重复停用不再递增。启用只改 ACTIVE | `iam:account:ver:{A}` 和全部目标会话。跨租户、产品和设备重新登录 |
| [租户停用或恢复](#settenantstatus) | iam_tenant.status 变化，tenant_version 加一 | `iam:tenant:{T}`，影响本租户管理与业务，不影响平台 |
| 成员启停、移除或恢复 | 成员状态发生变化时递增 membership_version。移除时写入 removed_at，重加另建 MEMBER。禁用和移除撤销该关系全部会话与 RT，恢复需新会话 | `iam:membership:{A}:{T}:{M}`，只影响该人在该租户的权限。单改称呼无需撤权 |
| [产品全局启停](#updateproduct) | 产品状态变化时，全部关联订阅的 entitlement_version 各加一 | 更新所有相关租户的 `iam:entitlement:{T}:{P}`，覆盖该产品各端，管理入口不受影响 |
| [租户订阅变更](#subscribe) | 已有订阅状态或时间窗变化时，仅该条 entitlement_version 加一 | 仅更新对应租户和产品的 `iam:entitlement:{T}:{P}`，Web 与小程序共用 |
| 当前退出或 RT 重放 | iam_refresh_session.status=REVOKED，写 revoked_at、revoke_reason | `iam:session:state:{S}`，不连带独立 sid |
| 业务本地禁用 | 业务库更新本人在该租户的本地档案 | 仅该业务拒绝数据操作，IAM 不设成员级产品开关 |

**授权变更的提交顺序**

1. 校验权限、参数、约束和影响集合。按 state_key 字典序取得细粒度事务锁，持久化 `iam_auth_state_guard(state_key PK,operation_id UUID,recovering boolean,existed_before boolean,created_at)`。写入时逐键记录权威行是否存在，旧记录的 existed_before 为空，表示未知。随后在锁外把前四类受影响键置为仅含 status=BLOCKED、operationId 的 JSON，清 TTL。未完成保护时不能当作成功。
2. 业务事务重核操作归属、recovering=false 和前置状态，更新权威行、版本、适用撤销记录，写 `iam_auth_state_outbox(state_key PK,guard_id,retry_count,next_retry_at,last_error,created_at,updated_at)`。guard_id 对应 operation_id。并发登录、刷新、切换及 SSO 复用同样检查保护和版本。
3. 提交后重读最新值，用 Lua 核对 operationId 再发布并释放保护，防止旧操作覆盖新状态。前四类正常键 TTL 7–30 天。会话 ACTIVE 的 TTL 为绝对剩余时间加一小时，REVOKED 取剩余时间和一小时较小者，非正则清理。单次退出与重放提交后直接发布 REVOKED，由 Outbox 补偿，网络分区可能短暂延迟。
4. 归属核验通过后，如果二次业务校验以 FORBIDDEN_ADMIN_SCOPE、ACCESS_DENIED 或 RESOURCE_CONFLICT 明确拒绝，回退到校验前的保存点，跳过业务写入。对有权威行的键提交 Outbox，按第 3 步恢复最新状态，向调用方返回原拒绝原因。缺行键保留保护，不新增 Outbox。归属异常、写入异常或事务结果不确定时不得主动解锁。
5. 发布失败保留补偿记录，指数退避并告警。平台按超时 [guard](#listguards) 的 state_key 和 operation_id [恢复](#recoverguard)。恢复先在同一状态锁下标记 recovering=true，阻止原变更继续提交，再在锁外按权威快照条件发布，失败保留记录供重试。仅当 existed_before=false、当前仍无权威行且该键无 Outbox 时，允许按首次创建回滚处理，原子撤销写入许可并仅移除同主保护，缺键时保持缺失。其他缺行保留保护。平台按 [Outbox](#listoutboxs) 的 state_key [重试](#retryoutbox)，复查库内状态，禁止直接删保护键。成功、失败、越权、重放均独立事务写 iam_audit_log，记录 request_id、actor_id 或 service_id、tenant_id、action、target、result、ip、device_info、脱敏 summary、created_at。

## 会话与密码

### 签发和持久化

| 数据 | 写入和读取规则 |
|---|---|
| iam_refresh_session | session_id 即 sid，UUID 主键。写 account_id、tenant_id、client_id（公开标识）、client_type、audience（库中单个文本）、status=ACTIVE、created_at、idle_expires_at、absolute_expires_at。按需保存 device_info、oidc_session_id、oidc_auth_time、authorized_scopes。小程序登录保留 wechat_binding_id，旧会话和 Web 保持空值 |
| 不可覆盖的版本快照 | 全部写 account_token_version。平台 tenant_id 和其他三版本为空。租户管理和业务会话加 tenant_id、membership_id、tenant_version、membership_version。业务再加 entitlement_version。适用字段必须存在 |
| iam_refresh_token | 256 位随机 RT，token_hash 为 SHA-256 小写十六进制 64 字符主键。写 session_id、issued_at、expires_at。consumed_at 和 revoked_at 初始空，部分唯一索引保证每 sid 最多一条未消费且未撤销记录 |
| oauth2_authorization | refresh_token_value 必须 NULL。自定义存储同时剔除 attributes 和 metadata 中原始 RT。兑换和独立 RT 存储共用事务 |
| AT | RS256 签名，头部非空 kid。声明 iss、sub=account_id、aud 单元素数组、sid、jti、iat、exp、client_id、client_type 及适用的租户与版本字段。业务 AT 必带 membership_id 和 membership_version，并与业务响应一致。管理 AT 不含 membership_id，租户管理 AT 保留 membership_version。exp 取签发后 1800 秒、空闲截止、绝对截止、非空订阅截止最小值，到期不签 |

[轮换签名密钥](#rotatekey)前核对 iam_jwk_key.kid 与 public_jwk.kid 一致，kty=RSA，解码 n/e，试签验签。私钥用 KEK 加密存 private_key_ciphertext。仅一把 ACTIVE，原钥转 VERIFY_ONLY，verify_until 覆盖旧令牌寿命后转 RETIRED 并写 retired_at。[JWKS](#readjwks) 仅发布前两种状态的公钥。

### 刷新和退出

1. 仅 401 TOKEN_EXPIRED 可合并刷新一次。Web BFF 按 sid 跨实例加锁，复读最新凭证，以 Basic 向 /oauth2/token 提交 refresh_token grant。小程序用[刷新接口](#refreshmini)交 client_id 和 refresh_token。禁止盲重发结果未知的 RT 或非幂等业务写入。
2. 按哈希定位会话，依统一顺序加锁后重读 RT 与会话，复核客户端登记、类型及令牌归属。若凭证已消费，即使产品停用也要独立提交整条 sid 撤销，再返回 REFRESH_REPLAY_DETECTED。Web 用 HTTP 400 和 error=invalid_grant，小程序用 401。已消费哈希至少保留至所属会话终态，不能按单条 expires_at 清理。
3. 正常轮换复核会话期限、guard、角色、全部适用版本和业务产品、租户、成员、订阅授权。产品停用时小程序普通刷新返回 403 ACCESS_DENIED，未消费的 RT 保持未消费。只有全部通过才更新 consumed_at，插入新哈希，更新 last_refresh_at 和空闲期限（默认 7 天，不超过原绝对截止）。新会话默认绝对期限 30 天。刷新不换租户，不改快照和偏好。Web 兑换端的 401 专指 invalid_client 和 INVALID_CREDENTIALS。
4. [当前退出](#logout)带 AT 撤销当前 sid，BFF 清本站会话后顶层导航 Portal，以同源 CSRF POST 清当前 SSO，停留退出完成页。单用 Portal Cookie 仅清当前 SSO。[全部退出](#logoutall)增加账号版本，撤销所有 sid、SSO，发布状态并清当前 Cookie，不改变账号启停。

### 自助改密和平台重置

超级管理员账号仅通过数据库维护。禁止应用内自助改密、强制改密及平台重置，按目标账号的实时角色拒绝，返回 403 FORBIDDEN_ADMIN_SCOPE。管理列表及总数排除超管，详情按未找到处理，绑定摘要为空。超管仍可登录及管理其他账号。以下流程仅适用于其他目标账号。

- 本人凭 AT 或 Portal 预会话和 CSRF 交 old_password、new_password，两者均非空，强制改密也验旧密码。更新 password_hash、must_change_password=false，执行全账号撤销并重新登录。
- 仅平台核验身份后[重置](#resetpassword)，无请求体，生成独立随机密码，仅本次返回 initial_password 和 must_change_password。仅限可重置的专用管理账号，须强制改密，撤销全部会话，保留微信绑定。个人账号请求返回 403。租户管理员不能重置他人密码。个人账号可通过 RESET_PASSWORD 找回，已登录无密码本人通过 SET_PASSWORD 首次设密。两者均递增账号版本并撤销全部刷新会话和 SSO。

## 业务鉴权与协同

1. 业务后端以固定 issuer 和 JWKS 验证签名，未知 kid 限频刷新一次。拒绝非 RS256、错误受众、标量或多元素 aud、缺失声明、非法版本和时间。要求 iat ≤ now < exp，有 nbf 时 now ≥ nbf。
2. 以产品只读 ACL 一次 MGET 账号、租户、成员、订阅、会话五键。看到 BLOCKED 立即 503 AUTH_STATE_UNAVAILABLE，看到 REVOKED 立即 401 SESSION_REVOKED。正常结构见[状态对象](#响应对象字典)。键缺失、格式损坏或读取失败，同组在途请求合并[回源](#authstate)，禁止拼接新旧快照。
3. 内部请求须 mTLS 和来源白名单，证书映射唯一产品。按 accountId、tenantId、membershipId、productCode、sid 核对持久归属，越权 403，归属不符 404 AUTH_CONTEXT_NOT_FOUND，业务端转会话失效。IAM 在同一 PG 快照读取五项并合入 guard。RECOVER_SET 条件回填不得覆盖更高版本、保护或撤销。Redis 故障仍可用库内权威结果并登记补偿，双故障 503。
4. 即使回源 200 也重验成员和会话的 membershipId 与 AT 一致、会话双期限、前四项状态及版本、订阅时间窗。失效版本 401，无订阅或窗口无效 403 PRODUCT_NOT_SUBSCRIBED。以已验证的 sub、tenant_id、membership_id、产品、客户端和 sid 构造 UserContext。所有读写删、AI 和 SSE 入口都用该租户限定数据。
5. 新版业务按 (tenant_id,membership_id) 幂等建本地档案，保留账号和姓名快照，不继承上次关系的权限，目标产品按当前入企邀请落实基础访问。其余新档默认无权，企业全员开放策略另按产品规则处理。业务管理员可先[检索](#searchmembers)有效成员预绑岗位，姓名匹配租户称呼或全局姓名，手机号只允许全号或后四位。现有[按账号查询](#batchactivemembers)不能用于新版授权。通过[按关系核验](#verifymemberships)确认当前身份，授权时重新读取。[批量回填](#batchmembers)按 1–200 个不同 UUID 查历史，含停用和移除，忽略外租户，按 account_id 关联。仅展示资料可缓存 3–5 分钟，不参与放行。
6. 调用成员检索和批量查询接口前，业务端先验本地权限，路径从当前上下文生成。跨租户请求必须在调用 IAM 前拒绝。IAM 再验服务身份、产品、租户、订阅和限流。客户端不得直连内部接口。

## 联调脚本

下面是可复现的验收步骤，未在真实环境执行。准备两个租户 T1、T2、两个产品 FORM、P2、同一个 PERSONAL 和两套不同的本地角色。保留每一步旧凭证用于负向验证，禁止写日志。完整矩阵见[接入规范 §7](iam-cross-language-integration-guide.md#L308)。

| 步骤 | 操作 | 观察 HTTP、数据库和业务侧 |
|---|---|---|
| 0a | 分别登记 WEB 和小程序，尝试手填 client_id 和 client_secret | 手填返回 400。正常登记返回不同的业务标识，仅 WEB 返回一次密钥。列表可查标识，不含密钥。登记和列表中的客户端对象均不含 status |
| 0b | 并发登记不同客户端，测试中注入一次重复标识 | 验证唯一索引拒绝冲突、回滚重试后标识互异，原记录未覆盖，元数据无孤行 |
| 0c | 按返回的标识替换配置，轮换 WEB 密钥 | 均命中原客户端，标识不变。新密钥可用，旧密钥失效，小程序通过替换配置更新 AppSecret |
| 1 | 平台创建 T1、T2，专用管理员首次登录，分别邀请同一号码并确认 | 首次改密后重登。首次无密码，第二次保留原凭证，同一 account_id、两条成员关系 |
| 2 | 业务先无订阅，再开 T1，最后开 T2 | 依次 403、进入 T1、优先 T1。无偏好的另一账号验证 joined_at 同秒按 tenant_id 排序 |
| 3 | 微信未绑、核验手机号、重复使用票据、重新登录 | 409 带 300 秒票据，首次成功仅一条身份记录，重用拒绝，再登复用绑定。另测换 AppID 后拒绝旧票据 |
| 3a | FORM 和 P2 使用不同 AppID，以同一手机号分别授权 | P2 未订阅时拒绝首绑。订阅后独立绑定同一账号，令牌的 aud 分别为 FORM 和 P2，不能跨客户端刷新。解绑 P2 后 FORM 仍可直接登录 |
| 4 | 列表后停用 T2 成员再切，恢复后切 T2 | 首次 403 不动来源和偏好。成功后新旧 sid 不同且绝对截止一致，旧标签写拒绝。另一端重登 FORM 进入 T2，P2 偏好不变 |
| 5 | 停用 T2 的 FORM 订阅后从两端重新登录，再恢复订阅 | 原先选中 T2 的账号回退到 T1，首次回退时 tenant_fallback 为 true。T2 的 P2 不受影响。重开后 T2 原 AT、RT 仍不可用。推进时钟验证等于开始放行、等于截止拒绝 |
| 5a | 在 T1 轮换 RT，全局停用 FORM，分别提交新旧 RT，再启用产品。另测 T2 订阅已停用时重复此流程 | 所有租户的两端均无法进入 FORM、正常刷新或切换。重放旧 RT 撤销对应 sid。管理入口可用。产品恢复后旧凭证仍无效，原先停用的订阅保持停用 |
| 6 | 依次移除重加、停租恢复、全局停用账号两次再启用 | 移除递增旧关系版本并联撤，重入新关系从 1 开始。停租恢复只升租户版本。全局停用只升一次账号版本，所有旧会话和 SSO 失效。尝试提升个人账号、停用或移除专用管理员均失败，原管理员保持唯一 |
| 7 | 同一码并发兑换，轮换后重放 RT，再模拟缺键和双故障 | 授权码仅一次成功。重放撤销该 sid。缺键同组仅回源一次，双故障拒绝。核验脱敏审计和补偿记录 |

## 数据库字段索引

按 PostgreSQL 基线列出列名和类型。点击表名查看默认值、CHECK、外键和索引。类型后的 ? 表示允许 SQL NULL。iam_version 是有界 bigint，iam_status 是仅允许 ACTIVE、DISABLED 的 text。主键列隐含非空。SQL 允许空值时，正文中的入口条件仍需由服务端执行。

**[iam_account](iam-v1.sql#L7)**　主键 `account_id`

`account_id uuid`、`username varchar(64)?`、`phone text?`、`password_hash text?`、`display_name text`、`account_type text`、`platform_role text?`、`must_change_password boolean`、`status iam_status`、`account_token_version iam_version`、`created_at timestamptz`、`updated_at timestamptz`

**[iam_tenant](iam-v1.sql#L27)**　主键 `tenant_id`

`tenant_id uuid`、`tenant_code varchar(20)`、`tenant_name varchar(100)`、`status iam_status`、`tenant_version iam_version`、`created_at timestamptz`、`updated_at timestamptz`

**[iam_account_tenant](iam-v1.sql#L51)**　主键 `id`

`id uuid`、`account_id uuid`、`tenant_id uuid`、`member_name text?`、`status text`、`iam_role text`、`membership_version iam_version`、`joined_at timestamptz`、`removed_at timestamptz?`、`join_invitation_id uuid?`

**[iam_product](iam-v1.sql#L67)**　主键 `id`

`id uuid`、`product_code text`、`product_name text`、`status iam_status`

**[iam_tenant_subscription](iam-v1.sql#L73)**　主键 `id`

`id uuid`、`tenant_id uuid`、`product_id uuid`、`status iam_status`、`entitlement_version iam_version`、`starts_at timestamptz`、`expires_at timestamptz?`、`roster_version iam_version`

**[iam_product_admin](iam-v1.sql#L417)**　主键 `tenant_id, product_id, membership_id`

`tenant_id uuid`、`product_id uuid`、`membership_id uuid`、`account_id uuid`、`admin_version iam_version`、`granted_at timestamptz`、`granted_by uuid`、`revoked_at timestamptz?`、`revoked_by uuid?`。未授权视为版本 1。首授为 2，撤销和再授沿同一行递增。名单集合改变只升一次 roster_version，不改订阅版本。

**[iam_recent_tenant](iam-v1.sql#L90)**　主键 `account_id, product_id`

`account_id uuid`、`product_id uuid`、`tenant_id uuid`、`membership_id uuid`、`updated_at timestamptz`

**[iam_external_identity](iam-v1.sql#L98)**　主键 `id`

`id uuid`、`account_id uuid`、`provider text`、`app_id text`、`openid text`、`unionid text?`、`created_at timestamptz`、`updated_at timestamptz`

**[oauth2_authorization_consent](iam-v1.sql#L114)**　主键 `registered_client_id,  principal_name`

`registered_client_id varchar(100)`、`principal_name varchar(200)`、`authorities varchar(1000)`

**[oauth2_registered_client](iam-v1.sql#L120)**　主键 `id`

`id varchar(100)`、`client_id varchar(100)`、`client_id_issued_at timestamptz`、`client_secret varchar(200)?`、`client_secret_expires_at timestamptz?`、`client_name varchar(200)`、`client_authentication_methods varchar(1000)`、`authorization_grant_types varchar(1000)`、`redirect_uris varchar(1000)?`、`post_logout_redirect_uris varchar(1000)?`、`scopes varchar(1000)`、`client_settings varchar(2000)`、`token_settings varchar(2000)`

**[oauth2_authorization](iam-v1.sql#L136)**　主键 `id`

`id varchar(100)`、`registered_client_id varchar(100)`、`principal_name varchar(200)`、`authorization_grant_type varchar(100)`、`authorized_scopes varchar(1000)?`、`attributes text?`、`state varchar(500)?`、`authorization_code_value text?`、`authorization_code_issued_at timestamptz?`、`authorization_code_expires_at timestamptz?`、`authorization_code_metadata text?`、`access_token_value text?`、`access_token_issued_at timestamptz?`、`access_token_expires_at timestamptz?`、`access_token_metadata text?`、`access_token_type varchar(100)?`、`access_token_scopes varchar(1000)?`、`oidc_id_token_value text?`、`oidc_id_token_issued_at timestamptz?`、`oidc_id_token_expires_at timestamptz?`、`oidc_id_token_metadata text?`、`refresh_token_value text?`、`refresh_token_issued_at timestamptz?`、`refresh_token_expires_at timestamptz?`、`refresh_token_metadata text?`、`user_code_value text?`、`user_code_issued_at timestamptz?`、`user_code_expires_at timestamptz?`、`user_code_metadata text?`、`device_code_value text?`、`device_code_issued_at timestamptz?`、`device_code_expires_at timestamptz?`、`device_code_metadata text?`

**[iam_client_metadata](iam-v1.sql#L179)**　主键 `registered_client_id`

`registered_client_id varchar(100)`、`product_id uuid?`、`client_type text`、`wechat_app_id text?`、`wechat_app_secret_ciphertext text?`、`wechat_app_secret_key_version integer?`

**[iam_refresh_session](iam-v1.sql#L193)**　主键 `session_id`

`session_id uuid`、`account_id uuid`、`tenant_id uuid?`、`membership_id uuid?`、`client_id varchar(100)`、`client_type text`、`audience text`、`status text`、`account_token_version iam_version`、`tenant_version iam_version?`、`membership_version iam_version?`、`entitlement_version iam_version?`、`created_at timestamptz`、`last_refresh_at timestamptz?`、`idle_expires_at timestamptz`、`absolute_expires_at timestamptz`、`revoked_at timestamptz?`、`revoke_reason text?`、`device_info text?`、`oidc_session_id text?`、`oidc_auth_time timestamptz?`、`authorized_scopes text?`、`wechat_binding_id uuid?`

**[iam_refresh_token](iam-v1.sql#L230)**　主键 `token_hash`

`token_hash text`、`session_id uuid`、`issued_at timestamptz`、`expires_at timestamptz`、`consumed_at timestamptz?`、`revoked_at timestamptz?`

**iam_refresh_session_archive**　归档保留 membership_id，无法证明所属任期的旧摘要保持空值。V14 只允许已撤销的历史租户会话缺少关系。平台会话不得填入关系。

**[iam_auth_state_guard](iam-v1.sql#L242)**　主键 `state_key`

`state_key text`、`operation_id uuid`、`recovering boolean`、`existed_before boolean?`、`created_at timestamptz`

**[iam_auth_state_outbox](iam-v1.sql#L250)**　主键 `state_key`

`state_key text`、`guard_id uuid?`、`retry_count integer`、`next_retry_at timestamptz`、`last_error text?`、`created_at timestamptz`、`updated_at timestamptz`

**[iam_audit_log](iam-v1.sql#L261)**　主键 `id`

`id uuid`、`request_id text`、`actor_id uuid?`、`service_id text?`、`tenant_id uuid?`、`action text`、`target text`、`result text`、`ip inet?`、`device_info text?`、`summary text?`、`created_at timestamptz`、`membership_id uuid?`、`subject_account_id uuid?`、`product_id uuid?`、`before_version iam_version?`、`after_version iam_version?`

**[iam_jwk_key](iam-v1.sql#L280)**　主键 `kid`

`kid text`、`status text`、`public_jwk jsonb`、`private_key_ciphertext bytea`、`kek_ref text`、`created_at timestamptz`、`activated_at timestamptz`、`verify_until timestamptz?`、`retired_at timestamptz?`

**[iam_sso_session](iam-v1.sql#L304)**　主键 `session_hash`

`session_hash text`、`authentication_method text`、`account_id uuid`、`account_token_version iam_version`、`created_at timestamptz`、`last_seen_at timestamptz`、`idle_expires_at timestamptz`、`absolute_expires_at timestamptz`、`revoked_at timestamptz?`

**[iam_tenant_invitation](iam-v1.sql#L336)**　主键 `invitation_id`。按企业与手机号唯一限制待接受行，记录受邀者、邀请人、凭证摘要及创建、截止、接受或撤销时间。产品按选择顺序写入 iam_invitation_product，(invitation_id, product_id) 唯一。

## 接口字段索引

按 OpenAPI 2.1.0 提取。点击方法路径可查看原始定义。快速定位到[认证与本人查询](#认证与本人查询)、[管理查询与建档](#管理查询与建档)、[租户与账号维护](#租户与账号维护)、[租户成员](#租户成员)、[产品订阅与客户端](#产品订阅与客户端)、[密钥与运维](#密钥与运维)、[内部服务](#内部服务)。

- AT 表示 Bearer JWT，Client 表示 HTTP Basic，Service 表示 mTLS，Portal+CSRF 表示 `__Host-iam` Cookie 加 X-CSRF-Token。管理 AT 的入口限制见首表。请求使用 HTTPS，JSON 为 UTF-8，兑换表单为 application/x-www-form-urlencoded。无 JSON 或表单行表示未定义请求体。
- 字段默认必填，名称后 ? 可省，null 必须显式允许。方括号表示数组，圆括号范围按字符串长度、数组条数或数值读，∞ 表示该项未设上限。斜线分隔备选值，∩ 叠加约束，叠加时继承基础对象必填项。UUID 用小写带连字符形式。请求体只发送列出的字段。
- 成功直接返回对象、数组或 204。错误 HTTP 对应下方 Error 加状态码的结构，OAuth 单独处理。429 按 Retry-After 秒退避。敏感响应 Cache-Control 为 no-store。密码、完整令牌、授权码、Cookie、微信凭证及密钥禁止写日志。

### 认证与本人查询

#### readDiscovery

[`GET /.well-known/openid-configuration`](openapi-v1.yaml#L12) · 公开或凭正文认证

- 200 `Discovery`
- 错误 HTTP 503

#### readJWKS

[`GET /.well-known/jwks.json`](openapi-v1.yaml#L28) · 公开或凭正文认证

- 200 `JWKS`
- 错误 HTTP 503

#### authorize

[`GET /oauth2/authorize`](openapi-v1.yaml#L44) · 公开或凭正文认证

- query `client_id ClientId`
- query `redirect_uri uri(1..1000)`
- query `response_type code`
- query `scope string(1..∞)`
- query `state string(1..500)`
- query `nonce string(1..∞)`
- query `code_challenge string(1..∞) ^[A-Za-z0-9_-]{43}$`
- query `code_challenge_method S256`
- 302 进入 Portal 或回调携带 code 和原 state，拒绝携带 error 和原 state。非法 URI 禁止跳转
- 错误 HTTP 400、403、429、503

#### exchange

[`POST /oauth2/token`](openapi-v1.yaml#L133) · Client

- 表单 `({grant_type: authorization_code, code: string(1..∞), redirect_uri: uri(1..1000), code_verifier: string(1..∞) ^[A-Za-z0-9._~-]{43,128}$} 或 {grant_type: refresh_token, refresh_token: string(1..∞)})`
- 200 `(AuthorizationCodeTokens / RefreshTokens)`
- 400 `{error: invalid_request/invalid_grant/unsupported_grant_type/unauthorized_client/invalid_scope, code: INVALID_REQUEST/INVALID_REDIRECT_URI/INVALID_PKCE/INVALID_AUTH_STATE_REQUEST/INVALID_CREDENTIALS/INVALID_TOKEN/TOKEN_EXPIRED/SESSION_REVOKED/ACCOUNT_DISABLED/ACCOUNT_VERSION_MISMATCH/TENANT_DISABLED/TENANT_VERSION_MISMATCH/MEMBERSHIP_REVOKED/MEMBERSHIP_VERSION_MISMATCH/ENTITLEMENT_VERSION_MISMATCH/REFRESH_REPLAY_DETECTED/PRODUCT_NOT_SUBSCRIBED/NO_AVAILABLE_TENANT/LOCAL_USER_NOT_AUTHORIZED/FORBIDDEN_ADMIN_SCOPE/ACCESS_DENIED, error_description?: string(1..∞)}`
- 401 `{error: invalid_client, code: INVALID_CREDENTIALS, error_description?: string(1..∞)}`
- 错误 HTTP 429、503

#### login

[`POST /api/auth/login`](openapi-v1.yaml#L282) · Portal+CSRF

- JSON `{identifier: string(1..∞), password: string(1..∞)}`
- 200 `({next: CONTINUE} 或 {next: CHANGE_PASSWORD} 或 {next: CONFIRM_TENANT, tenants: [TenantChoice](2..∞)})`。仅为兼容旧预会话保留 CONFIRM_TENANT，新登录不返回此分支。
- 错误 HTTP 400、401、403、429、503

#### confirmTenant

[`POST /api/auth/confirm-tenant`](openapi-v1.yaml#L360) · Portal+CSRF

- JSON `{tenant_id: uuid(1..∞)}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、429、503

#### changePassword

[`POST /api/auth/change-password`](openapi-v1.yaml#L396) · AT 或 Portal+CSRF

- JSON `{old_password: string(1..∞), new_password: string(1..∞)}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、429、503

#### wechatLogin

[`POST /api/auth/wechat/login`](openapi-v1.yaml#L438) · 公开或凭正文认证

- JSON `{client_id: BusinessClientId, code: string(1..∞)}`
- 200 `BusinessTokens`
- 错误 HTTP 400、401、403、409、429、503

#### wechatBind

[`POST /api/auth/wechat/bind`](openapi-v1.yaml#L482) · 公开或凭正文认证

- JSON `{binding_ticket: string(1..∞), phone_code: string(1..∞)}`
- 200 `BusinessTokens`
- 错误 HTTP 400、401、403、409、429、503

#### refreshMini

[`POST /api/auth/refresh`](openapi-v1.yaml#L528) · 公开或凭正文认证

- JSON `{client_id: BusinessClientId, refresh_token: string(1..∞)}`
- 200 `BusinessSessionTokens`
- 错误 HTTP 400、401、403、429、503

#### switchTenant

[`POST /api/auth/switch-tenant`](openapi-v1.yaml#L570) · AT

- JSON `{target_tenant_id: uuid(1..∞)}`
- 200 `BusinessSessionTokens`
- 错误 HTTP 400、401、403、429、503

#### logout

[`POST /api/auth/logout`](openapi-v1.yaml#L612) · AT 或 Portal+CSRF

- 204 成功，无正文
- 错误 HTTP 400、401、403、429、503

#### logoutAll

[`POST /api/auth/logout-all`](openapi-v1.yaml#L635) · AT 或 Portal+CSRF

- 204 成功，无正文
- 错误 HTTP 400、401、403、429、503

#### me

[`GET /api/iam/me`](openapi-v1.yaml#L658) · AT 或 Portal

- 200 `{account_id: uuid(1..∞), display_name: string(1..∞) \S, password_set: boolean, tenant_id: (uuid(1..∞) / null), tenants: [TenantChoice]}`
- 错误 HTTP 400、401、403、429、503

#### productsForTenant

[`GET /api/iam/tenants/{tenant_id}/products`](openapi-v1.yaml#L715) · AT 或 Portal

- path `tenant_id uuid(1..∞)`
- 200 `[Product]`
- 错误 HTTP 400、401、403、429、503

#### myMembership

[`GET /api/iam/tenants/{tenant_id}/membership`](openapi-v1.yaml#L751) · AT 或 Portal

- path `tenant_id uuid(1..∞)`
- 200 `Membership`
- 错误 HTTP 400、401、403、429、503

### 管理查询与建档

#### listTenants

[`GET /api/admin/tenants`](openapi-v1.yaml#L785) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `keyword? string(1..∞)`
- 200 `{items: [Tenant], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### createTenant

[`POST /api/admin/tenants`](openapi-v1.yaml#L859) · AT

- JSON `{tenant_code: TenantCodeInput, tenant_name: string(1..100) \S}`
- 200 `{tenant: Tenant, account_id: uuid(1..∞), username: string(1..∞), initial_password: string(1..∞)}`
- 错误 HTTP 400、401、403、404、409、429、503

#### checkTenantCodeAvailability

[`GET /api/admin/tenant-code-availability`](openapi-v1.yaml#L931) · AT · 平台管理员或超级管理员

- 必填查询参数 `tenant_code` 与创建接口使用相同规则。
- 200 示例 `{"tenant_code":"shjd","username":"shjd_admin","available":true}`。编码或用户名已占用时返回 200 和 `available=false`。
- 错误 HTTP 400、401、403、429、503

#### listAccounts

[`GET /api/admin/accounts`](openapi-v1.yaml#L973) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `keyword? string(1..∞)`
- 200 `{items: [Account], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### listProducts

[`GET /api/admin/products`](openapi-v1.yaml#L1048) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `keyword? string(1..∞)`
- 200 `{items: [Product], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### createProduct

[`POST /api/admin/products`](openapi-v1.yaml#L1122) · AT

- JSON `{product_code: string(1..∞) ^[A-Z][A-Z0-9_]{0,31}$ 排除 IAM_ADMIN, product_name: string(1..∞) \S}`
- 200 `Product`
- 错误 HTTP 400、401、403、404、409、429、503

#### listClients

[`GET /api/admin/clients`](openapi-v1.yaml#L1174) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `keyword? string(1..∞)`
- 200 `{items: [Client], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### registerClient

[`POST /api/admin/clients`](openapi-v1.yaml#L1248) · AT

- JSON `({client_name: string(1..200) \S, product_id: uuid(1..∞), client_type: WEB, redirect_uris: 去重[uri(1..1000)](1..∞)} 或 {client_name: string(1..200) \S, product_id: uuid(1..∞), client_type: WECHAT_MINI, wechat_app_id: string(1..∞) \S, wechat_app_secret: 只写非空字符串，不含空白和等号})`
- 200 `({client: (Client ∩ {client_id: BusinessClientId, client_type?: WEB, product_id?: uuid}), client_secret: ClientSecret} 或 {client: (Client ∩ {client_id: BusinessClientId, client_type?: WECHAT_MINI})})`
- 错误 HTTP 400、401、403、404、409、429、503

#### listKeys

[`GET /api/admin/keys`](openapi-v1.yaml#L1384) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- 200 `{items: [Key], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### listGuards

[`GET /api/admin/auth-state/guards`](openapi-v1.yaml#L1452) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- 200 `{items: [Guard], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### listOutboxs

[`GET /api/admin/auth-state/outbox`](openapi-v1.yaml#L1520) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- 200 `{items: [Outbox], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### listAudit

[`GET /api/admin/audit-logs`](openapi-v1.yaml#L1588) · AT

- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `tenant_id? uuid(1..∞)`
- query `actor_id? uuid(1..∞)`
- query `request_id? string(1..∞)`
- query `action? string(1..∞)`
- 200 `{items: [Audit], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

### 租户与账号维护

#### renameTenant

[`PATCH /api/admin/tenants/{tenant_id}`](openapi-v1.yaml#L1684) · AT

- path `tenant_id uuid(1..∞)`
- JSON `{tenant_name: string(1..100) \S}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### setTenantStatus

[`PUT /api/admin/tenants/{tenant_id}/status`](openapi-v1.yaml#L1734) · AT

- path `tenant_id uuid(1..∞)`
- JSON `{status: ACTIVE/DISABLED}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### setAccountStatus

[`PUT /api/admin/accounts/{account_id}/status`](openapi-v1.yaml#L1783) · AT

- path `account_id uuid(1..∞)`
- JSON `{status: ACTIVE/DISABLED}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### renameAccount

[`PATCH /api/admin/accounts/{account_id}`](openapi-v1.yaml#L1837) · AT

- path `account_id uuid(1..∞)`
- JSON `{display_name: string(1..∞) \S}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### resetPassword

[`POST /api/admin/accounts/{account_id}/reset-password`](openapi-v1.yaml#L1886) · AT

- path `account_id uuid(1..∞)`
- 200 `{initial_password: string(1..∞), must_change_password: true}`
- 错误 HTTP 400、401、403、404、409、429、503

#### identities

[`GET /api/admin/accounts/{account_id}/identities`](openapi-v1.yaml#L1943) · AT

- path `account_id uuid(1..∞)`
- 200 `[Identity]`
- 错误 HTTP 400、401、403、429、503

#### unbind

[`DELETE /api/admin/accounts/{account_id}/identities/{identity_id}`](openapi-v1.yaml#L1979) · AT

- path `account_id uuid(1..∞)`
- path `identity_id uuid(1..∞)`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

### 租户成员

#### listSubscribedProducts

[`GET /api/admin/tenants/{tenant_id}/subscribed-products`](openapi-v1.yaml#L2020) · AT

- 200 SubscribedProducts，仅当前有效产品，无订阅返回空 items。admin_count 含暂时停用的保留项。
- 错误 HTTP 400、401、403、429、503。

#### getProductAdmins

[`GET /api/admin/tenants/{tenant_id}/subscribed-products/{product_id}/admins`](openapi-v1.yaml#L2048) · AT

- 200 ProductAdminRoster，按关系排序的完整名单。候选分页不影响名单。
- 错误 HTTP 400、401、403、429、503。产品失效后返回 403 PRODUCT_NOT_SUBSCRIBED。

#### replaceProductAdmins

[`PUT /api/admin/tenants/{tenant_id}/subscribed-products/{product_id}/admins`](openapi-v1.yaml#L2080) · AT

- JSON `{roster_version, membership_ids}`，完整集合，关系不可重复，空数组撤销全部。新增须有效，停用保留项可留或撤。200 ProductAdminRoster，同版本同集合不写。
- 错误 HTTP 400、401、403、409、429、500、503。过时或无效新增整批 409，刷新后复核。500 先回读，禁止自动重放。

#### listMembers

[`GET /api/admin/tenants/{tenant_id}/members`](openapi-v1.yaml#L2133) · AT

- path `tenant_id uuid(1..∞)`
- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `keyword? string(1..∞)`
- 200 `{items: [AdminMembership], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### updateMember

[`PATCH /api/admin/tenants/{tenant_id}/memberships/{membership_id}`](openapi-v1.yaml#L2216) · AT

- path `tenant_id uuid(1..∞)`
- path `membership_id uuid(1..∞)`
- query `expected_version integer(1..9007199254740991)` 必填，版本不符或已移除返回 409
- JSON `至少一项 {member_name?: (string(1..∞) \S / null), status?: ACTIVE/DISABLED}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### removeMember

[`DELETE /api/admin/tenants/{tenant_id}/memberships/{membership_id}`](openapi-v1.yaml#L2287) · AT

- path `tenant_id uuid(1..∞)`
- path `membership_id uuid(1..∞)`
- query `expected_version integer(1..9007199254740991)` 必填，版本不符或已移除返回 409
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

### 产品订阅与客户端

#### updateProduct

[`PATCH /api/admin/products/{product_id}`](openapi-v1.yaml#L2338) · AT

- path `product_id uuid(1..∞)`
- JSON `至少一项 {product_name?: string(1..∞) \S, status?: ACTIVE/DISABLED}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### subscriptions

[`GET /api/admin/tenants/{tenant_id}/subscriptions`](openapi-v1.yaml#L2391) · AT

- path `tenant_id uuid(1..∞)`
- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- 200 `{items: [Subscription], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### subscribe

[`PUT /api/admin/tenants/{tenant_id}/subscriptions/{product_id}`](openapi-v1.yaml#L2466) · AT

- path `tenant_id uuid(1..∞)`
- path `product_id uuid(1..∞)`
- JSON `{expected_version: integer(0..9007199254740991), status: ACTIVE/DISABLED, starts_at: integer(0..253402300799), expires_at: (integer(0..253402300799) / null)}`
- 200 `Subscription`
- 错误 HTTP 400、401、403、404、409、429、503

#### configureClient

[`PUT /api/admin/clients/{client_id}/configuration`](openapi-v1.yaml#L2548) · AT

- path `client_id ClientId`
- JSON `({redirect_uris: 去重[uri(1..1000)](1..∞)} 或 {wechat_app_id: string(1..∞) \S, wechat_app_secret: 只写非空字符串，不含空白和等号})`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### rotateClientSecret

[`POST /api/admin/clients/{client_id}/rotate-secret`](openapi-v1.yaml#L2618) · AT

- path `client_id ClientId`
- 200 `{client_secret: ClientSecret}`
- 错误 HTTP 400、401、403、404、409、429、503

### 密钥与运维

#### rotateKey

[`POST /api/admin/keys/rotate`](openapi-v1.yaml#L2660) · AT

- 200 `Key`
- 错误 HTTP 400、401、403、404、409、429、503

#### recoverGuard

[`POST /api/admin/auth-state/guards/recover`](openapi-v1.yaml#L2690) · AT

- JSON `{state_key: string(1..∞), operation_id: uuid(1..∞)}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

#### retryOutbox

[`POST /api/admin/auth-state/outbox/retry`](openapi-v1.yaml#L2735) · AT

- JSON `{state_key: string(1..∞)}`
- 204 成功，无正文
- 错误 HTTP 400、401、403、404、409、429、503

### 内部服务

#### authState

[`POST /internal/iam/auth-state`](openapi-v1.yaml#L2775) · Service

- JSON `{accountId: uuid(1..∞), tenantId: uuid(1..∞), membershipId: uuid(1..∞), productCode: string(1..∞) ^[A-Z][A-Z0-9_]{0,31}$ 排除 IAM_ADMIN, sid: uuid(1..∞)}`
- 200 `AuthState`
- 错误 HTTP 400、401、403、404、429、503

#### wechatAccessToken

[`POST /internal/iam/wechat/access-token`](openapi-v1.yaml#L2866) · Service

- 仅 store-worker，按 WECHAT_TOKEN 和客户端授权。传 client_id、可选 rejected_version，200 WechatTokenResponse。只允许内存短缓存。
- 错误 HTTP 400、401、403、429、503，详见[工单 26](store-copilot-integration.md#工单-26-微信后台服务)。

#### resolveWechatRecipients

[`POST /internal/iam/tenants/{tenant_id}/wechat/recipients/resolve`](openapi-v1.yaml#L2895) · Service

- 仅 store-worker，按 WECHAT_RECIPIENT 和客户端授权。传 client_id、membership_ids，意愿模式另传 consent_session_ref，200 WechatRecipientsResponse。
- 首绑或已绑定微信登录在签发事务记录绑定 ID，刷新和切企保留，历史空值须重新微信登录后方可核对意愿。投递另查当前绑定。保护及故障整批 503，其他错误 HTTP 400、401、403、429。

#### verifyMemberships

[`POST /internal/iam/tenants/{tenant_id}/memberships/verify`](openapi-v1.yaml#L2932) · Service

- JSON `{membership_ids}`，1–200 个互异标准小写 UUID，无查询。200 VerifyMembershipsResponse，按 ID 关联。见[按关系实时核验](iam-cross-language-integration-guide.md#按关系实时核验)。
- 错误 HTTP 400、401、403、429、503。保护整批失败。

#### membershipInvitationGrant

[`GET /internal/iam/tenants/{tenant_id}/memberships/{membership_id}/invitation-grant`](openapi-v1.yaml#L2964) · Service

- 无查询和请求体。200 MembershipInvitationGrant，仅 invitation_id 可空。
- 错误 HTTP 400、401、403、404、429、503。404 MEMBERSHIP_NOT_FOUND 重验关系。

#### searchMembers

[`GET /internal/iam/tenants/{tenant_id}/members`](openapi-v1.yaml#L2997) · Service

- path `tenant_id uuid(1..∞)`
- query `page? integer(1..9007199254740991) 默认1`
- query `size? integer(1..100) 默认20`
- query `keyword? string(1..∞)`
- 200 `{items: [ActiveMember], page: integer(1..9007199254740991), size: integer(1..9007199254740991), total: integer(0..9007199254740991)}`
- 错误 HTTP 400、401、403、404、429、503

#### batchMembers

[`POST /internal/iam/tenants/{tenant_id}/members/batch`](openapi-v1.yaml#L3078) · Service

- path `tenant_id uuid(1..∞)`
- JSON `{account_ids: 去重[uuid(1..∞)](1..200)}`
- 200 `[Member](0..200)`
- 错误 HTTP 400、401、403、429、503

#### batchActiveMembers

仅供旧调用方。

[`POST /internal/iam/tenants/{tenant_id}/members/active-batch`](openapi-v1.yaml#L3768) · Service

- 路径使用当前租户，无查询参数。正文 `account_ids` 为 1–200 个互异的标准小写 UUID。
- 200 返回 `{items: [{account_id, display_name}]}`，仅包含有效个人成员，按 ID 精确比对，不缓存。
- 错误 HTTP 400、401、403、429、503。状态保护时整批失败，不得使用历史资料替代。

#### invitationGrant

仅供旧调用方。

[`GET /internal/iam/tenants/{tenant_id}/members/{account_id}/invitation-grant`](openapi-v1.yaml#L3728) · Service

- 使用本人已校验的租户及账号 UUID，无查询参数，产品由证书决定。
- 200 `{invitation_id: uuid 或 null}`。仅用于本次入企定向产品的基础授权，null 不代表账号或成员有效。禁止缓存。
- 错误 HTTP 400、401、403、429、503

### 响应对象字典

- [`Error400`](openapi-v1.yaml#L3906) `{code: INVALID_REQUEST/INVALID_REDIRECT_URI/INVALID_PKCE/INVALID_AUTH_STATE_REQUEST, message: string(1..∞), request_id: string(1..∞)}`
- [`Error401`](openapi-v1.yaml#L3929) `{code: INVALID_CREDENTIALS/INVALID_TOKEN/TOKEN_EXPIRED/SESSION_REVOKED/ACCOUNT_DISABLED/ACCOUNT_VERSION_MISMATCH/TENANT_DISABLED/TENANT_VERSION_MISMATCH/MEMBERSHIP_REVOKED/MEMBERSHIP_VERSION_MISMATCH/ENTITLEMENT_VERSION_MISMATCH/REFRESH_REPLAY_DETECTED, message: string(1..∞), request_id: string(1..∞)}`
- [`Error403`](openapi-v1.yaml#L3960) `{code: PRODUCT_NOT_SUBSCRIBED/NO_AVAILABLE_TENANT/LOCAL_USER_NOT_AUTHORIZED/FORBIDDEN_ADMIN_SCOPE/ACCESS_DENIED, message: string(1..∞), request_id: string(1..∞)}`
- [`Error404`](openapi-v1.yaml#L3984) `{code: AUTH_CONTEXT_NOT_FOUND/MEMBERSHIP_NOT_FOUND/NOT_FOUND, message: string(1..∞), request_id: string(1..∞)}`
- [`Error409`](openapi-v1.yaml#L4006) `({code: UNBOUND_EXTERNAL_IDENTITY, message: string(1..∞), request_id: string(1..∞), binding_ticket: string(1..∞), expires_in: 300} 或 {code: IDENTITY_CONFLICT/RESOURCE_CONFLICT, message: string(1..∞), request_id: string(1..∞)})`
- [`Error429`](openapi-v1.yaml#L4055) `{code: RATE_LIMITED, message: string(1..∞), request_id: string(1..∞)}`
- [`Error503`](openapi-v1.yaml#L4075) `{code: AUTH_STATE_UNAVAILABLE, message: string(1..∞), request_id: string(1..∞)}`
- [`Discovery`](openapi-v1.yaml#L4095) `{issuer: uri(1..∞), authorization_endpoint: uri(1..∞), token_endpoint: uri(1..∞), jwks_uri: uri(1..∞), response_types_supported: [string(1..∞)], subject_types_supported: [string(1..∞)], id_token_signing_alg_values_supported: [string(1..∞)]}`
- [`JWKS`](openapi-v1.yaml#L4141) `{keys: [{kty: RSA, kid: string(1..∞) \S, n: string(1..∞) 排除 [^A-Za-z0-9_-], e: string(1..∞) 排除 [^A-Za-z0-9_-]}](1..∞)}`
- [`AuthorizationCodeTokens`](openapi-v1.yaml#L4183) `(BusinessWebTokens 或 PlatformAdminTokens 或 TenantAdminTokens)` grant_type=authorization_code。三个 Web 入口均须返回 ID Token。
- [`RefreshTokens`](openapi-v1.yaml#L4191) `(BusinessWebTokens 或 PlatformAdminTokens 或 TenantAdminTokens)` grant_type=refresh_token。ID Token 可选，沿用原会话入口和租户，禁止自动回退。
- [`BusinessWebTokens`](openapi-v1.yaml#L4201) `(WebTokenFields ∩ {scope?: openid})` 业务 Web 必须返回实际进入的租户、关系 ID、关系版本及是否自动回退。
- [`PlatformAdminTokens`](openapi-v1.yaml#L4210) `(WebTokenFields ∩ {scope?: openid platform/platform openid})` 平台管理不绑定租户，禁止返回租户、关系及回退字段。
- [`TenantAdminTokens`](openapi-v1.yaml#L4224) `(WebTokenFields ∩ {scope?: openid tenant/tenant openid})` 租户管理必须返回已确认的租户，禁止返回两个关系字段及业务回退标志。
- [`WebTokenFields`](openapi-v1.yaml#L4238) `{access_token: string(1..∞), refresh_token: string(1..∞), expires_in: integer(1..9007199254740991), token_type: Bearer, tenant_id?: uuid(1..∞), membership_id?: uuid, membership_version?: integer(1..9007199254740991), tenant_fallback?: boolean, id_token?: string(1..∞), scope?: string(1..∞)}`
- [`BusinessTokens`](openapi-v1.yaml#L4285) `{access_token: string(1..∞), refresh_token: string(1..∞), expires_in: integer(1..9007199254740991), token_type: Bearer, tenant_id: uuid(1..∞), membership_id: uuid, membership_version: integer(1..9007199254740991), tenant_fallback: boolean, scope?: string(1..∞)}`
- [`BusinessSessionTokens`](openapi-v1.yaml#L4331) `(BusinessTokens ∩ {tenant_fallback?: false})` 刷新业务会话或主动切换租户成功时，租户回退标志固定为 false。
- [`TenantChoice`](openapi-v1.yaml#L4339) `{tenant_id: uuid(1..∞), tenant_name: string(1..100) \S}`
- [`Tenant`](openapi-v1.yaml#L4356) `{tenant_id: uuid(1..∞), tenant_code: string(2..20) ^[a-z][a-z0-9]{1,19}$, tenant_name: string(1..100) \S, status: ACTIVE/DISABLED}`
- [`Account`](openapi-v1.yaml#L4382) `{account_id: uuid(1..∞), username: (string(1..∞) / null), phone_masked: (string(1..∞) / null), display_name: string(1..∞) \S, account_type: PERSONAL/TENANT_ADMIN/PLATFORM, platform_role: (PLATFORM_SUPER_ADMIN/PLATFORM_ADMIN/PLATFORM_AUDITOR / null), status: ACTIVE/DISABLED, must_change_password: boolean}`
- [`Member`](openapi-v1.yaml#L4438) `{account_id: uuid(1..∞), display_name: string(1..∞) \S, phone_masked: (string(1..∞) / null), member_status: ACTIVE/DISABLED/REMOVED}`
- [`Membership`](openapi-v1.yaml#L4591) `{account_id: uuid(1..∞), display_name: string(1..∞) \S, phone_masked: (string(1..∞) / null), member_status: ACTIVE/DISABLED/REMOVED, member_name: (string(1..∞) \S / null), iam_role: MEMBER/TENANT_ADMIN, joined_at: integer(0..9007199254740991)}`
- [`Product`](openapi-v1.yaml#L4640) `{product_id: uuid(1..∞), product_code: string(1..∞) ^[A-Z][A-Z0-9_]{0,31}$ 排除 IAM_ADMIN, product_name: string(1..∞) \S, status: ACTIVE/DISABLED}`
- [`Subscription`](openapi-v1.yaml#L4669) `{product_id: uuid(1..∞), entitlement_version: integer(1..9007199254740991), status: ACTIVE/DISABLED, starts_at: integer(0..253402300799), expires_at: (integer(0..253402300799) / null)}`
- [`BusinessClientId`](openapi-v1.yaml#L4703) `cli_` 加去掉连字符的小写 UUID v4，共 36 字符。
- [`ClientId`](openapi-v1.yaml#L4709) 业务标识或预置的 `iam-admin-web`。
- [`ClientSecret`](openapi-v1.yaml#L4715) 32 字节随机值的无填充 Base64URL 编码，共 43 字符。
- [`Client`](openapi-v1.yaml#L3780) `{client_id: ClientId, client_name: string(1..200) \S, client_type: WEB/WECHAT_MINI, product_id: (uuid(1..∞) / null), redirect_uris: [uri(1..1000)], wechat_app_id: (string(1..∞) \S / null)}` WEB 的 `redirect_uris` 至少包含一个地址且不得重复，微信 AppID 为 null。小程序的 `redirect_uris` 可为空数组，产品与微信 AppID 均非 null。
- [`Identity`](openapi-v1.yaml#L4796) `{id: uuid(1..∞), provider: WECHAT_MINI, app_id: string(1..∞), created_at: integer(0..9007199254740991)}`
- [`Key`](openapi-v1.yaml#L4821) `{kid: string(1..∞) \S, status: ACTIVE/VERIFY_ONLY/RETIRED, activated_at: integer(0..9007199254740991), verify_until: (integer(0..9007199254740991) / null)}`
- [`Audit`](openapi-v1.yaml#L4851) `{id: uuid(1..∞), request_id: string(1..∞), actor_id: (uuid(1..∞) / null), tenant_id: (uuid(1..∞) / null), action: string(1..∞), target: string(1..∞), result: string(1..∞), summary: (string(1..∞) / null), created_at: integer(0..9007199254740991)}`
- [`Guard`](openapi-v1.yaml#L4907) `{state_key: string(1..∞), operation_id: uuid(1..∞), created_at: integer(0..9007199254740991)}`
- [`Outbox`](openapi-v1.yaml#L4927) `{state_key: string(1..∞), guard_id: (uuid(1..∞) / null), retry_count: integer(0..9007199254740991), next_retry_at: integer(0..9007199254740991), last_error: (string(1..∞) / null)}`
- [`AccountState`](openapi-v1.yaml#L4961) `({status: ACTIVE/DISABLED, version: integer(1..9007199254740991)} 或 {status: BLOCKED, operationId: uuid(1..∞)})`
- [`TenantState`](openapi-v1.yaml#L4992) `({status: ACTIVE/DISABLED, version: integer(1..9007199254740991)} 或 {status: BLOCKED, operationId: uuid(1..∞)})`
- [`MembershipState`](openapi-v1.yaml#L5027) `({status: ACTIVE/DISABLED/REMOVED, membershipId: uuid, version: integer(1..9007199254740991)} 或 {status: BLOCKED, operationId: uuid(1..∞)})`
- [`EntitlementState`](openapi-v1.yaml#L5062) `({status: ACTIVE/DISABLED, version: integer(1..9007199254740991), startsAt: integer(0..253402300799), expiresAt: (integer(0..253402300799) / null)} 或 {status: BLOCKED, operationId: uuid(1..∞)})`
- [`SessionState`](openapi-v1.yaml#L5105) `{status: ACTIVE/REVOKED, membershipId: uuid, idleExpiresAt: integer(0..9007199254740991), absoluteExpiresAt: integer(0..9007199254740991)}`
- [`AuthState`](openapi-v1.yaml#L5129) `{account: AccountState, tenant: TenantState, membership: MembershipState, entitlement: EntitlementState, session: SessionState}`
- [`ActiveMember`](openapi-v1.yaml#L5149) `{membership_id, account_id, display_name, phone_masked, member_status: ACTIVE}`
- [`SubscribedProducts`](openapi-v1.yaml#L4476) `{items: [{product_id, product_code, product_name, starts_at, expires_at, admin_count}]}`
- [`ProductAdminRoster`](openapi-v1.yaml#L4507) `{product_id, roster_version, items: [{membership_id, account_id, display_name, membership_status, account_status, admin_version}]}`
- [`VerifyMembershipsResponse`](openapi-v1.yaml#L5170) `{items: [已知八字段或 UNKNOWN 两字段]}`
- [`MembershipInvitationGrant`](openapi-v1.yaml#L5208) `{membership_id, account_id, invitation_id}`
