# IAM Center · M1 和 M2 开发任务

原 M1、M2 状态见[实际进度](../../roadmap.md)。文末新增 WX-01 和 WX-02。此处 S 编号隶属本轮 M0 总计划，区别于旧 plan.md 的章节。跨仓依赖见[总计划](../../../integration/docs/iam-store-rbac/04-development-plan.md)。

## 执行约定

- 各卡的人工核对和证据由开发执行者负责。仅用户能完成的流程体验按 [AGENTS.md](../../AGENTS.md) 记录，统一留到 [M9-I01](../../../integration/docs/iam-store-rbac/05-integration-acceptance.md)，不要求用户逐卡验收。
- 下列每一项所属项目均为 **IAM Center**。先读 [AGENTS.md](../../AGENTS.md)、[需求清单](../../../store-copilot/docs/product-admin-changes.md)、[技术设计](01-technical-design.md)、[数据库设计](02-database-design.md)、[A1/A2](03-api-design.md) 和 [C1](../../../integration/docs/iam-store-rbac/02-identity-contract.md) 的相关章节。I 编号见[测试计划](05-test-plan.md)。
- 表中 Java 路径相对 server/src/main/java/com/iam，Web 相对 web/apps，V 序号指 server/src/main/resources/db/migration 待新增增量。除指定范围，每项均允许增改对应单测、集成测试、必要的构建期夹具和本仓 roadmap.md。只有明确标出的旧逻辑或路由可删。涉及公开变更的任务同步本仓 OpenAPI 对应片段及直接受影响的契约测试和样例，涉及迁移同步 docs/iam-v1.sql 目标基线。不得修改历史迁移、原计划、Store 文件或真实环境。
- 命令从 IAM 根目录执行。每项先跑 `mvn -f server/pom.xml test`，完成表中定向验证后跑 `git diff --check`。涉及 API 另跑 `python3 -B -m unittest discover -s docs/tests`，涉及 Web 另跑 `(cd web && npm run typecheck && npm run build)`，再执行浏览器检查。依赖和隔离条件见测试计划。每项完成须有新增正反例、原回归结果、人工证据、实际命令和审查记录。失败、未跑及外部阻塞单列。服务仅在隔离测试中启动，结束后核对本次启动端口释放。
- 每个任务独立编译和验证，不把中间状态用于生产。M1 在放宽唯一约束前先改读取、签发和键。M2-S02 与 M2-S03 可并行，OpenAPI 共用文件按路径分块整合。M2-S05 可在 M1 结束后独立开展，避免同时改同一浏览器夹具。M2-S06 依赖三条分支汇合。两个项目在正式联合切换前各以契约夹具进行独立验证。

```mermaid
flowchart LR
    A1[M1-S01] --> A2[M1-S02] --> A3[M1-S03] --> A4[M1-S04] --> A5[M1-S05] --> A6[M1-S06]
    A6 --> B1[M2-S01]
    B1 --> B2[M2-S02] --> B4[M2-S04] --> B6[M2-S06]
    B1 --> B3[M2-S03] --> B6
    A6 --> B5[M2-S05] --> B6
```

## M1 · 一次入企的身份、会话及状态

### M1-S01 · 关系扩表与升级预检

- IAM-07、IAM-08、IAM-18。依赖 M0 评审完成，后续 M1-S02。
- 范围为 V12、infrastructure/RefreshSessionArchive、AuthStateCache，token/AuthStateService、OutboxOperations、RefreshTokenStore 的旧 sid 清理分支，audit 包、server/README.md。无 API 变化。按数据库设计增加候选键、可空关系列、审计字段与索引。建立预检、偏好原行绑定、旧租户会话与 RT 撤销、Outbox 登记、已撤旧 sid 缓存与标记清除及新归档摘要。补事务内审计写方法。
- 保留旧唯一性、账号和邀请数据、SSO、原归档规则。除上述已撤旧 RT 早拒绝外，暂不改邀请、令牌签发与响应、外部身份或角色。
- I01 自动化，新增 MembershipMigrationIT。执行 `mvn -f server/pom.xml -Pintegration -Dit.test=MembershipMigrationIT,InvitationMigrationIT,SessionStateIT verify`。人工核对空库和脱敏升级夹具行数、旧约束名、备份恢复记录。以旧业务数据完整、旧租户凭证终止、重复迁移无新增为完成标准。

### M1-S02 · 业务签发与会话绑定

- IAM-08、IAM-12、IAM-13。依赖 M1-S01，后续 M1-S03。
- 范围为 auth 包内 TenantAuthorizationFlow、SasAuthorizationStore、SasCodeProvider、BusinessTokens、Web 与微信签发和切换入口，token 包内 RefreshTokenStore、SessionAuthority、AccessTokenCustomizer、AccessTokenVerifier、RefreshTokenRotationAuthenticationProvider，admin/AdminAccess。无新 DDL。按 C02 修改业务 AT 和业务令牌响应。
- 从服务端解析未移除有效关系，绑定授权码、会话、偏好及轮换所有者。兑换复核预选关系与版本，目标切换与初次签发共用一致性检查。保留 nonce、PKCE、回调、重放、原 sid、绝对截止和管理响应。缓存键切换、邀请及产品管理员不在本项。
- I02 自动化，执行 `mvn -f server/pom.xml -Pintegration -Dit.test=AccessTokenIT,RefreshTokenIT,WebSasIT,WechatLoginIT,SwitchTenantIT,LogoutIT verify`。人工比对两端响应与脱敏会话表、管理分支、跨产品切换失败后的偏好。以所有签发路径写入正确关系且不凭版本匹配另一关系为完成标准。

### M1-S03 · 五态缓存、Guard、Outbox 和回源

- IAM-12、IAM-13、IAM-18。依赖 M1-S02，后续 M1-S04。
- 范围为 infrastructure/AuthStateKey、AuthStateCache，token/AuthStateService、AuthStateLookup、AuthStateController、GuardOperations、OutboxOperations 及所有构造旧键的调用方，包括 admin/bff、identity、tenant、auth、token，deploy/tests/acl_test.sh 和必要 ACL 模板。无 DDL，改 C03。
- 将请求字段名上限调至 12 并校验必填和重复键；按新关系键同步解析、existed_before、批量 SQL、回源归属、会话值、保护、发布和修复。仍存在的旧 restore 仅在本增量按原行 ID 保护，下一项删除。保留保护态优先、幂等补偿、锁外 IO、最小只读 ACL，不新增管理员缓存或远端事件。
- I03 自动化，执行 `mvn -f server/pom.xml -Pintegration -Dit.test=AuthStateIT,AuthStateLookupIT,GuardOperationsIT,OutboxOperationsIT,SessionStateIT,AdminBffIT verify`。人工核对普通、保护、撤销快照及积压清理，检查 `rg -n 'iam:membership:' server/src/main/java` 全部构造点。以乱序发布不覆盖新值、旧键无读取、缺键可权威回源为完成标准。

### M1-S04 · 邀请入企、定向接续与偏好

- IAM-06、IAM-07、IAM-09、IAM-12、IAM-17。依赖 M1-S03，后续 M1-S05。
- 范围为 V13、auth/Invitation*、TenantAuthorizationFlow、SasAuthorizationStore、SasCodeProvider、CurrentIdentityController，tenant/InvitationPolicy、MemberService、InternalMemberController、admin/MemberController 的读查询及邀请来源保留。C05 接续上下文内部改造，公开邀请响应不变。
- 换复合 FK 和部分唯一，删除 restore，首次和再次加入走同一原子插入，保存关系审计。成员预览、本人、偏好和历史按设计选择行，提交及兑换绑定新关系。保留多产品有序列表、无目标入企、409 幂等、旧链接不发凭证。隔离测试仅验证加入与读取，旧管理写入口在 M1-S05 替换前不得发布。不增加产品授权。
- I04 自动化，保留 CoreMigrationIT 的 V2 历史断言，在 MembershipMigrationIT 的 V13 独立 schema 验证保留旧偏好且允许新行，仅阻止第二条未移除关系。执行 `mvn -f server/pom.xml -Pintegration -Dit.test=CoreMigrationIT,MembershipMigrationIT,InvitationIT,InvitationPolicyIT,CurrentIdentityIT,InternalMembersIT,WebSasIT verify`。人工核对移除前后邀请、旧偏好、旧接续和新行主键。以多次任职留史、禁用仍占位、并发只提交一次为完成标准。

### M1-S05 · 成员启停移除与多任期约束切换

- IAM-07、IAM-08、IAM-10、IAM-11、IAM-17。依赖 M1-S04，后续 M1-S06。
- 范围为 V14、tenant/MemberService、token 关系会话撤销方法、admin 下 MemberController、AdminSecurity、AdminAuditRoute、SensitiveOperations、admin/src/Members.vue、api.ts 及成员相关页面调用。完成会话 CHECK、A1 成员接口，删除按账号写成员路由。
- 关系 ID 加预期版本防止旧页误伤新入企，启停和移除走保护协议，撤销该关系会话与 RT，保留历史记录、专用管理员保护、称呼更新、限流及审计。普通员工不得变为 IAM 管理员。产品管理员联撤在 M2-S01 实施。
- 按[技术设计第 4 节](01-technical-design.md#4-管理名单与界面)在 Members.vue 落实 IAM-10 移除员工二次确认。用管理端页面测试核对提示原文、默认焦点、取消与确认分支。不新增交接查询或确认参数。
- I05 自动化，保留 CoreMigrationIT.createSession 不动。在 MembershipMigrationIT 的 V14 和最新版本 schema 新建带关系的会话夹具，仅更新使用新库的原手工造会话用例，确保错误约束测试触发预期检查。执行 `mvn -f server/pom.xml -Pintegration -Dit.test=MemberServiceIT,AdminApiIT,SensitiveOperationsIT,InvitationIT,RefreshTokenIT,SecurityAuditIT,CoreMigrationIT,MembershipMigrationIT verify` 并构建后执行 `(cd web && node apps/admin/tests/pages.cjs)`。人工从旧页面提交旧关系删除，核验新关系不变及历史只读。以启停保留 ID、恢复需重登、其他企业不受影响为完成标准。

### M1-S06 · 身份契约和升级回归

- IAM-12、IAM-13、IAM-18。依赖 M1-S05，后续 M2-S01、M2-S05。为 Store 提供 C02、C03 固定样例。
- 范围为 docs 下现行 OpenAPI、SQL 基线、跨语言规范、业务流程、接入手册、契约评审与 tests，server/README.md、部署检查样例。无额外 DDL 或路由。对齐 V12 至 V14、A1 成员接口、C02 与 C03 的响应分支、版本、回源和迁移门槛，保留管理与非业务样例。不得提前声明 C04 新核验可用。
- I06 自动化，执行 `python3 -m openapi_spec_validator docs/openapi-v1.yaml`、`mvn -f server/pom.xml -Pintegration verify`。人工对比旧、新响应与升级前后表结构，核对新增字段对管理分支禁用。以提供方正反例和隔离升级通过为完成标准，消费方尚未同步的差异必须列为发布依赖。

## M2 · 产品管理员与精确成员核验

### M2-S01 · 管理员授权表与离企联撤

- IAM-04、IAM-10、IAM-16、IAM-17。依赖 M1-S06，后续 M2-S02、M2-S03。
- 范围为 V15、tenant 包新增 ProductAdminService 和关系授权查询、MemberService、audit 包。无外部 API 增量。实现保留名单和两个版本、事务差分、资格判断、逐项审计、按原关系覆盖全部产品的联撤。
- 保留停订授权、订阅版本及其他人和其他企业状态，不读取业务任务，不引入自动指定。外部路由和 UI 后置。
- I07 自动化，新增 ProductAdminServiceIT。执行 `mvn -f server/pom.xml -Pintegration -Dit.test=ProductAdminServiceIT,MemberServiceIT,SubscriptionServiceIT,MembershipMigrationIT,SecurityAuditIT verify`。人工对照差分、停订下离企、名单版本与审计。以并发移除后无有效授予、失败全部回滚为完成标准。

### M2-S02 · 租户端名单和产品接口

- IAM-02、IAM-03、IAM-04、IAM-16、IAM-17。依赖 M2-S01，后续 M2-S04。
- 范围为 admin 下新增 SubscribedProductController、AdminSecurity、AdminAuditRoute、AdminAccess、AdminJson、管理 BFF 校验，tenant 包名单服务的管理入口适配。无 DDL。按 A1 增有效产品与名单 GET、名单 PUT。
- 复核当前管理身份、有效窗口及目标归属，保护名单并发版本及结果未知重读。保留平台订阅功能和审计隔离，不开放历史入口、购买入口或产品业务角色配置。
- I09 自动化，新增 ProductAdminApiIT。执行 `mvn -f server/pom.xml -Pintegration -Dit.test=ProductAdminApiIT,AdminApiIT,AdminBffIT,SubscriptionServiceIT verify`。人工经同源 BFF 验证空态、增补及过期后直连拒绝。以仅本租户专用管理员能管理有效产品为完成标准。

### M2-S03 · 关系目录、核验与邀请依据

- IAM-05、IAM-14、IAM-15、IAM-16。依赖 M2-S01，后续 M2-S06。供 Store 联调 C04、C05。
- 范围为 tenant/InternalMember*、MemberReadAccess、新关系控制器、只读核验 SQL、docs/tests/test_store_copilot.py、common/ErrorCode、服务操作审计和独立限流配置定义。无 DDL。实现 C04 至 C06 增量。只读 SQL 独立于 M2-S02 的管理入口。
- 独立 ActiveMember、逐关系返回与 UNKNOWN，保留历史展示和服务凭证边界。新邀请依据按关系限定当前产品。禁止把旧账号核验、缓存或缺项当成功。无名单编辑、无业务 RBAC。
- I08 自动化，执行 `mvn -f server/pom.xml -Pintegration -Dit.test=InternalMembersIT,AuthStateLookupIT,InvitationIT,SecurityAuditIT verify`。人工用合成数据比较两个证书产品、单条和 200 条、乱序混合以及停订。以已知及未知字段精确、撤销后下一请求可见、无跨租户披露为完成标准。

### M2-S04 · 租户端产品管理页面

- IAM-03、IAM-04。依赖 M2-S02，后续 M2-S06。
- 范围为 admin/src/App.vue、api.ts、新增 SubscribedProducts.vue 和对应样式、测试。无 DDL，不改接口，消费 A1。
- 租户入口按有效产品展示名单，保留暂时停用人员，多选差分、清空、冲突刷新、失败保留、窗口到期关闭和过期响应丢弃。沿用现有视觉规范与管理 BFF。不得把分页候选当完整名单，不调整平台目录或 Portal。
- I09 自动化，构建后执行 `(cd web && node apps/admin/tests/pages.cjs)`。人工两标签并发编辑、跨页保留选择、续费恢复和零订阅空态。以页面与服务端名单一致且停订无其他管理入口为完成标准。

### M2-S05 · 平台订阅引导与邀请直达回归

- IAM-01、IAM-02、IAM-06。依赖 M1-S06，后续 M2-S06。
- 范围为 admin/src/Tenants.vue、Credentials.vue、Subscriptions.vue、Invitations.vue、portal/src/Invite.vue 与对应前端测试、PortalBrowserE2E、订阅和邀请 IT。无 DDL 或新增 API。读取创建返回的 tenant，在一次性凭证展示后引导订阅，允许跳过。
- 保留编码预查、唯一专用账号、无目标入企、多目标逐项直达及默认全选后可手动取消。平台不指定产品管理员，不增加购买或离企流程。
- I10 自动化，构建后执行 `(cd web && node apps/portal/tests/pages.cjs && node apps/admin/tests/pages.cjs)`、`mvn -f server/pom.xml -Pintegration -Dit.test=TenantServiceIT,SubscriptionServiceIT,ProductServiceIT,InvitationIT,PortalBrowserE2E verify`。人工分别走跳过、开通、重购和失效入口。以凭证只显示一次、入口失败不损失成员关系或切错企业为完成标准。

### M2-S06 · 提供方契约与联验

- IAM-02、IAM-05、IAM-06、IAM-18。依赖 M2-S03、M2-S04、M2-S05，后续 M4-S01、M9-I01。
- 范围为 M1-S06 的提供方文档和样例、docs/tests、deploy/clients/store-copilot 检查说明、web/README.md、跨入口 IT。无额外 DDL、API。收口 A1、C01 至 C06，核对 SQL 基线、ACL 样例及请求容量。保留其他产品的登录行为和管理客户端协议，禁止用模拟结果替代外部联签。
- I11 自动化，执行[测试计划](05-test-plan.md)全量命令。人工核对发布演练、基线和升级版本，记录撤权可见性、限流及 Outbox 证据。以提供方全部通过且交付消费夹具为本项完成标准。相邻消费契约比对待其同步后必须通过方可联合上线，不形成反向开发依赖。

## 工单 26 · 微信专项补充任务（待实施）

沿用本页执行约定。见[联合调度](../../../integration/docs/iam-store-rbac/04-development-plan.md)、[方案](../../../integration/docs/iam-store-rbac/08-wechat-subscription.md)与[测试计划](05-test-plan.md)。不改登录响应，不实现业务模板、队列或代发。

### WX-01 · 共享微信调用凭据

- 前置 M2-S06，后继 WX-02。抽取 identity/WechatPhoneVerifyProvider 的取证逻辑，复用 auth/WechatRegistrations 登记与凭证指纹，对手机号换号和后台请求提供统一缓存。按 AppID 隔离、合并刷新、版本防旧写、轮换失效，过期前刷新，区分认证和后台请求资源。微信网络调用不占数据库事务。
- 无业务 DDL 或对外新接口。同步 IAM 专用缓存权限、超时、脱敏指标与配置说明。补 WechatPhoneVerifyProviderTest、MockWechatServer、多实例 IT，验证 IW1 和原微信登录首绑。除通用命令外跑 `mvn -f server/pom.xml -Pintegration verify`，记录正常和缓存降级取证次数。

### WX-02 · 收件绑定与内网接口

- 前置 WX-01，后继 Store WX-03。按[数据库增量](02-database-design.md)新增小程序会话绑定快照。覆盖 WechatLoginService、WechatBindingService、RefreshTokenStore、租户切换，保持外部令牌与原登录兼容。按[接口增量](03-api-design.md)实现两项 C07，贯通 MemberServiceIdentity、InternalMemberSecurity、MemberReadAccess、服务审计、独立容量及内网部署配置。
- 更新提供方 OpenAPI、SQL 基线、正反样例、发布版本、服务证书及来源示例、交接手册和契约测试。禁止写入真实凭据。执行通用命令、完整集成测试及网关隔离验证，完成 IW2–IW4，交付脱敏样例与指纹。真实证书和容量在 WX-05 联验。
