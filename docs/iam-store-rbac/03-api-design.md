# IAM 接口设计稿

A1、A2 为 M0 目标，A3 为工单 26 增量。管理端新增和变更由本文件定义。两个项目共同消费的参数、样例、重试与错误码只以 [C01 至 C07](../../../integration/docs/iam-store-rbac/02-identity-contract.md) 为准。现有 [OpenAPI](../openapi-v1.yaml) 暂不改动。

## A1. 租户管理入口

以下相对路径统一以 `/api/admin/tenants/{tenant_id}` 为前缀。浏览器通过已有 `/bff/admin/api/admin/...` 转发，复用同源 Cookie、写请求 Origin 和 X-CSRF-Token，拒绝浏览器透传 Authorization。BFF 服务端使用管理 Bearer。AdminSecurity 显式把 memberships 和 subscribed-products 路径纳入 Scope.MEMBERS，AdminAccess 核对当前租户与专用管理员，不能落到默认 PLATFORM 分支。新控制器加入 AdminJson 的 assignableTypes，沿用响应协商和写入前校验。AdminAuditRoute 同步注册方法及资源，成员移除保留 SensitiveOperations 限流和告警。新服务写入事务内复查会话、租户与管理员资格。

字段沿用 C01 的 U、V、秒、封闭对象规则。所有读无正文，均返回 200 JSON、no-store。仅列出的查询参数可用，同名参数不能重复。空值表示字段仍必填。新增字段不用全局替换共享 DTO，尤其不能改变 /api/iam/me、本人 membership 与旧 batch 响应。

| 方法与相对路径 | 参数 | 返回或动作 |
|---|---|---|
| GET /members | 保留 page、size、keyword 可选。页从 1 起，默认 20、上限 100 | 现有分页形状，items 保留 Membership 全字段，新增 membership_id U、membership_version V、admin_candidate 布尔。按 joined_at 降序、关系 ID 升序，历史行只读。admin_candidate 仅启用个人账号、有效在职关系且不在保护中为真 |
| PATCH /memberships/{membership_id} | 查询 expected_version V 必填，JSON 至少一个字段，member_name 非空白文本或 null，status 为 ACTIVE 或 DISABLED | 204 无体。按租户和关系锁定，版本等于当前值才改。称呼不改变授权版本，同状态不重复递增。不能通过此路径恢复 REMOVED |
| DELETE /memberships/{membership_id} | 查询 expected_version V 必填，无体 | 204 无体。仅当前企业对应关系。终止状态与联撤见[技术设计](01-technical-design.md)。不得重定向到同账号后续关系 |
| GET /subscribed-products | 无参数 | `{items:Product[]}`，按 product_code 升序，只列本租户当前启用且订阅有效的产品。零项空数组 |
| GET /subscribed-products/{product_id}/admins | 无参数 | Roster 完整保留名单，按 membership_id 排序。产品失效后接口同时关闭 |
| PUT /subscribed-products/{product_id}/admins | JSON 必含 roster_version V、membership_ids U[]，可空数组、禁止重复。按集合全量替换，禁止提交账号或角色 | 200，返回写后 Roster。配置、增补、替换及撤销复用。新增必须是本租户有效个人，禁用中的原项可保留或撤销 |

- Product 有 product_id U、product_code 产品码、product_name 文本、starts_at 秒、expires_at 秒或 null、admin_count 非负安全整数。取自订阅和产品联表，人数只数该租户该产品未撤销行，避免 join 其他一对多表造成重复。
- Roster 有 product_id U、roster_version V、items 管理员数组。行含 membership_id U、account_id U、display_name 文本、membership_status（ACTIVE 或 DISABLED）、account_status（ACTIVE 或 DISABLED）、admin_version V。列表和版本同一快照，临时停用时有效身份为假，保留项不丢失。编辑器先读整份名单，候选分页仅决定可新增项，不能用一页候选替换名单。
- 原 `PATCH/DELETE /members/{account_id}` 随新版管理端下线，不允许兼容性转发给最新关系。把 MemberController、AdminAuditRoute、AdminSecurity、Members.vue、测试夹具和调用手册在同一发布单元切换。旧静态资源清理后要求刷新。AdminInput.Reader 保留拒绝重复键、额外字段和尾随 JSON 的规则。

### 示例

示例中租户只有一个生效产品，尚无管理员。

```json
{"items":[{"product_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","product_code":"FORM","product_name":"智能填报","starts_at":1800000000,"expires_at":null,"admin_count":0}]}
```

租户管理员通过 PUT 首次指定一人，名单和该成员版本都从 1 升至 2。

```json
{"roster_version":1,"membership_ids":["44444444-4444-4444-8444-444444444444"]}
```

```json
{"product_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","roster_version":2,"items":[{"membership_id":"44444444-4444-4444-8444-444444444444","account_id":"11111111-1111-4111-8111-111111111111","display_name":"林禾","membership_status":"ACTIVE","account_status":"ACTIVE","admin_version":2}]}
```

增补时提交原 ID 加新 ID，替换时仅提交保留与新增项，撤销全部提交 `{"roster_version":2,"membership_ids":[]}`。同版本同集合返回原值无写入，过时版本即使同集合也返回 409。任何一项无效整批拒绝，名单和单人版本不前进。写入结果不明时先 GET 比对，不自动重放或自动覆盖新名单。

### 管理错误

沿用 C06 的错误体。400 INVALID_REQUEST 表示非法参数、重复 ID、字段类型错误或缺版本。401 按既有失效会话和凭证处理。403 FORBIDDEN_ADMIN_SCOPE 表示入口、账号类型或路径租户不符，403 PRODUCT_NOT_SUBSCRIBED 覆盖未知产品、不归本租户、停订及时间窗外，不返回历史名单。404 NOT_FOUND 用于路径关系未命中。409 RESOURCE_CONFLICT 覆盖过期版本、终态重写、禁止移除的专用账号、重复接受邀请、非有效新增人选，后者不透露外租户身份。429 RATE_LIMITED 保留 Retry-After。503 AUTH_STATE_UNAVAILABLE 表示保护或权威读取失败。AdminJson 将未确认的事务错误映射为 500 INTERNAL_ERROR，须回读名单确认，不能自动重发。开放列表读取期间发现相关保护时保守失败并允许重试，不将查询失败解释为零个管理员。

## A2. 跨项目提供方实施表

| C1 章节 | 代码、契约及处理 |
|---|---|
| C01、C02 | token/AccessTokenCustomizer 与 AccessTokenVerifier 分开处理平台、租户管理和业务 AT。auth/BusinessTokens、SasCodeProvider、token/RefreshTokenRotationAuthenticationProvider 覆盖微信、切企、Web 两种兑换。OpenAPI 的公共 Web 令牌属性层声明新增字段，仅业务分支要求两字段，两个管理分支的外部令牌响应体禁带这两字段。租户管理 AT 内部仍带原 membership_version，不增 membership_id，由 AdminAccess 依据已验 sid 读关系，平台 AT 无两字段。BusinessTokens 封闭对象同步增加必填项。保留 scope、id_token 和 tenant_fallback 原约束 |
| C03 | AuthStateController 流式解析增加必填 membershipId，REQUEST_JSON 的 maxNameLength 从 productCode 的 11 改为最长合法键 membershipId 的 12，并保留严格重复键、单层和字符串长度约束，AuthStateLookup.Context 增该值并校验两次归属。对管理 OAuth 响应体的禁用规则要逐字段声明，不能只拒绝两字段同时出现。MembershipState 只改普通分支，BLOCKED 形状原样。SessionState 业务分支强制关系字段，缺关系的历史撤销 sid 返回上下文不存在。同步快照构造、Lua、ACL 检查样例、管理工具和回源请求示例 |
| C04 | InternalMemberSecurity 增显式匹配和审计动作。GET members 使用独立 ActiveMember 对象，不在封闭 Member 的 allOf 外附加属性。旧 batch 按账号优先未移除行，否则按 removed_at、joined_at、id 降序第一行。旧 active-batch 限未移除行并同步三段成员键。两者均不得作为 Store 新授权依据 |
| C04、C06 | tenant 包新关系控制器使用 MemberReadAccess.readEligibility，保持只读可重复读事务、先租户和订阅后人员。verify 按服务独立容量配置，不与目录争用，限流依赖异常返回 503，不能将未执行核验伪装成空结果。回源保持每实例内存限流，Redis 中断仍可读主库五态，若必需的实时核验失败，仍不能执行业务 |
| C05 | InvitationHandoff、TenantAuthorizationFlow、SAS 复核邀请、关系、产品和账号。新关系 invitation-grant 先判定个人是否有效，再左联本次被接受邀请和调用产品。不命中有效关系用新增 404 MEMBERSHIP_NOT_FOUND，命中有效关系但无此产品依据返回 null。旧账号接口仅供现有其他调用者，限制为当前有效行，Store 不回退 |
| C06 | common/ErrorCode、OpenAPI 路径及响应枚举、InternalMemberSecurity、MemberServiceIdentity、MemberReadAccess、SecurityAudit 对齐。认证沿用内网 mTLS 和直连来源，不能以用户名、请求体产品码或公网 BFF 代替。跨项目超时与重试采用 C06 |

**核验实现。** 严格解析 membership_ids，采用现有流式校验方式在第 201 项即拒绝。用 unnest 的请求 ID 集左联限定租户、个人类型的关系子查询，再按产品左联授权。关联条件写在子查询或 ON 中，避免 WHERE 消除未知行。守卫按账号键与该关系键查验，任一受保护则整批 503。已知行独立判断账号、成员及有效管理员，未授予时版本为 1，撤销行参与版本读取。UNKNOWN 不能含人员字段。按请求 ID 覆盖率验证结果，不按下标拼接。读主库，禁止跨请求复用。服务操作审计只记服务、产品、租户、动作和结果。

## A3. 微信后台服务增量（WX-02）

报文、可用性和失败语义由 [C07](../../../integration/docs/iam-store-rbac/02-identity-contract.md) 统一定义。待实现，禁止在普通成员查询、登录令牌、管理 BFF 或公网代理添加收件信息。

- 在 MemberServiceIdentity 现有证书、产品和来源检查后，按 service_id、操作、已登记小程序 client_id 精确授权，默认拒绝两项新增能力。store-api 和 store-worker 分别登记，相同产品不能推导出相同权限。按指纹轮换时权限和限额随服务。
- InternalMemberSecurity 显式匹配两条新路径，取证路径无 tenant 变量，不能套用强制解析 tenant 的成员分支。安全上下文保留服务和产品供控制器校验。凭证与收件各有独立容量、超时、服务审计及 no-store，禁止默认回落到成员搜索或认证回源。
- 取证复用 WechatRegistrations 和 WX-01，不暴露配置密文或原始异常。收件复用 MemberReadAccess.readEligibility 及账号与关系保护检查，在同一只读快照完成限定关系与绑定查询。会话核对模式只返回绑定标识，投递模式才允许返回 openid。无需调用公开登录接口或循环发起 verify。
