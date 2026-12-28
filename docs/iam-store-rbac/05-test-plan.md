# IAM 验证计划

以下均为实施后的验收设计，本次 M0 没有执行迁移、业务测试或真实联调。

## 1. 夹具与必测用例

构造平台专用账号、甲乙各一名租户专用管理员、个人甲员与乙员。甲员有甲企 M1、乙企 M3，甲企移除后新建 M2，刻意让 M1 原令牌与 M2 的关系版本同为 1。M1、M2、M3 在本段仅指测试关系。两企均订阅产品 P，甲企另有 Q，各配 Web 与不同 AppID。另备零订阅丙企。每个用例独立重置夹具，使用 AdjustableClock 推进边界，服务证书对应 P、Q，数据全为测试值。

| 编号与任务 | 预置和动作 | 核查与通过条件 |
|---|---|---|
| I01 · M1-S01 | 分别从空 schema 和含 V11 旧租户会话、已撤销会话、归档、历史邀请、账号密码、AppID、订阅、偏好的库升级。重复执行，再用孤儿偏好和残余 guard 测预检 | 新增 MembershipMigrationIT 复用 InvitationMigrationIT 的独立 schema 和 V8 Java 迁移方法。核对行数、主外键、索引、偏好、旧会话及 RT 终止和 Outbox，旧档案不猜任期，异常预检阻断。保留一条旧 ACTIVE 缓存及读标记，检查清除成功、补偿出队、旧 RT 早拒绝与归档 |
| I02 · M1-S02 | 0、1、多租户双端登录。取授权码后变更成员版本再兑换。并发刷新，切企前取消订阅，恢复后重登再切企。单端和全局退出 | WebSasIT、AccessTokenIT、WechatLoginIT、RefreshTokenIT、SwitchTenantIT、LogoutIT 对比响应、声明、会话及偏好。旧码拒绝、重放撤销、失败不换上下文、新旧 sid 独立且绝对寿命不延长 |
| I03 · M1-S03 | 注入旧键、新键缺项、旧值迟到、BLOCKED、订阅边界、Redis 中断和回源失败。交叉传旧 M 与新 sid。延迟发布和模拟 guard 所有者变化 | AuthStateIT、AuthStateLookupIT、GuardOperationsIT、OutboxOperationsIT 查完整五态、404 归属、保护优先、重试积压消退、旧值不覆盖撤销。对旧 sid 注入迟到 ACTIVE，证明无标记不能回填。真实 HTTP 发送含 membershipId 的五字段合法请求应 200，13 字符未知键、漏键与重复键均应 400。消费方收到异常不得清理任职或放行 |
| I04 · M1-S04 | 丙企无目标邀请，甲企多目标邀请。接受后保留旧接续，再移除并重邀。屏障同步两次确认，另测试邀请过期、禁用重邀及写入回滚 | InvitationIT、InvitationPolicyIT 检查一次新增、一次消费，冲突无二次凭据。原 adminInvitationToFirstCompanyRemovalAndRejoinAcrossHttp 和 removalRequiresFreshInviteAndOldSessionDoesNotRevive 改断言两行不同 ID、原邀请仍留在历史、新行仅 MEMBER。旧凭据、旧偏好及旧接续不认新关系 |
| I05 · M1-S05 | 甲企旧页持原关系，依次禁用、恢复、移除、重邀，随后提交旧页更新及移除。并发执行刷新与移除，尝试删除唯一专用管理员和以错三列关系写会话 | MemberServiceIT、AdminApiIT、SensitiveOperationsIT、SecurityAuditIT、MembershipMigrationIT 检查 204/拒绝、版本、外键、历史终态、停用保留 ID、全家族撤销、M3 不变。后提交不能存活，审计关联旧关系 |
| I06 · M1-S06 | 交叉验证 Web 三种入口、微信、切企、回源、管理成员路由。分别删必填字段、混入管理分支、设置非法版本，比较 V14 与基线 | test_tenant_fallback、test_oauth_token_errors、test_store_copilot、test_member_responses 增减样例，正例均通过且反例均失败。验证应用真实响应，拒绝结构错误或跨任期回源 |
| I07 · M2-S01 | 甲员兼 P、Q 管理员，乙员兼 P。禁用恢复甲员，再停订 Q，屏障同步 P 新增和离企。注入一条审计写入失败 | 新 ProductAdminServiceIT 验差分、两个版本、全产品撤销、禁用保留、其他人及其他企业不变、失败整体回滚。联撤后重开 Q 和重新入企不复活任一旧授权 |
| I08 · M2-S03 | 同企业混合有效、临时禁用、已移除、全局禁用、非个人、未知及外企业关系。交换 P/Q 身份，测 0、1、200、201 项、重复键、乱序、保护、限流与证书来源不符 | InternalMembersIT 核验每 ID 一行、已知八字段、未知仅两字段、失效依据 404、无定向依据 200 null。单独验证无管理员与服务失败、账号停用与成员移除不同。观察批量 SQL 次数及无跨请求授权缓存 |
| I09 · M2-S02、M2-S04 | 甲企专用管理员在两标签打开名单。先新增甲员再增补乙员，旧标签覆盖、清空、替换、重新指定，跨页选人与禁用保留。尝试平台、个人或乙企操作。打开后停订和续费 | ProductAdminApiIT、AdminBffIT 及管理站浏览器查名单、审计、菜单和 HTTP。过时写入 409，不丢另一人。越权 403。停订入口关闭，恢复仍有效名单，撤后再授须用新版本。读失败不能变空名单 |
| I10 · M2-S05 | 并发建租同码，关闭凭证框后分别跳过与开通，邀请零项和两项。一个入口临时失效，另一个成功。调整时间到起始、截止前一秒、截止时及续费后 | TenantServiceIT、SubscriptionServiceIT、ProductServiceIT、InvitationIT、PortalBrowserE2E 及页面测试。编码冲突只写一次、凭证仅一次、主动直达、错误入口不切错租户，过期不恢复旧凭证，邀请无管理权 |
| I11 · M2-S06 | 合并全部分支，在隔离环境从 V11 和空库运行至 V15，执行全量命令。以真实部署拓扑的测试副本核对两端登记、证书、ACL、P/Q、回源及实时核验峰值 | 核对 V15 与 SQL 基线约束、提供方样例、M4 后双方比对、撤权可见性、服务 P95/P99、429、批次数、失败恢复和最老积压。未签时延预算及真实外部调用单独登记，不能依据模拟放行 |

**I05 管理端页面补验**　在 apps/admin/tests/pages.cjs 分别选中正常及已禁用员工。点击「移除」核对企业、员工、[IAM-10 提示全文](../../../store-copilot/docs/product-admin-changes.md#iam-10-移除员工二次确认)、红色「确认移除」及「取消」默认焦点。打开、取消、关闭均不发 DELETE。重新打开并确认时仅向所选关系发送一次带预期版本的 DELETE，不调用业务交接接口。禁用和恢复不显示移除警告。产品管理员联撤在 I07 验证。

I11 另跑 `mvn -f server/pom.xml -Pintegration -Dit.test=ClientServiceIT,WechatRegistrationsIT verify` 及原 plan.md 客户端登记专项。在无 FORM 的环境分别登记两端，验证禁止手填凭证、标识冲突回滚、密钥轮换、无独立 status、跨客户端隔离和产品停用期间已消费 RT 重放仍撤销原 sid。

### 受影响的旧断言

在 IAM 根目录执行 `rg -l 'iam_refresh_session|iam_recent_tenant|iam:membership:' server/src/test/java/com/iam`。当前命中 25 个测试或夹具文件，既有直接写库也有只读断言。CoreMigrationIT 固定 spring.flyway.target=2，历史偏好与会话夹具不得按新规则改写。由 MembershipMigrationIT 另建 V13、V14 与最终版本的 schema 验证重入、旧偏好及新会话约束。对使用目标库的测试逐类核查 SessionStateIT、PlatformSessions、SwitchTenantIT、WebSasIT、WechatLoginIT 及授权保护用例。先补正确的有效关系，再单独构造每个错误字段，防止因缺其他必填列而误判为目标约束有效。检查 deploy/tests/acl_test.sh 中两组产品读者和三段成员键。补充管理 PUT 携带不支持的 Accept 时拒绝且不写入，以及事务结果未确认时仅回读验证。

## 2. 历史回归映射

[原计划验收](../../plan.md)带短横线的编号与 Store 的 AC01 等分开。测试数据沿用上节。涉及业务侧的验证在 [M9 联验](../../../integration/docs/iam-store-rbac/05-integration-acceptance.md)完成。这里只替换被新决策覆盖的前提。

| 原编号 | 操作与判据 | 证据与任务 |
|---|---|---|
| AC-01 | 双端按最近有效关系进入，失效回退，首次按加入时间和企业排序。定向邀请只进受邀企业 | I02、I04，M1-S02、M1-S04 |
| AC-02 | 甲企 P 和 Q 不同时间窗，分别验证开始含、结束不含，登录后还要本地资格 | I10，M2-S05 |
| AC-03 | 只停甲 P，再全局停 P。甲 Q 保留，乙 P 仅受全局影响。管理入口可用 | I10，M2-S05 |
| AC-04 | 甲关系禁用恢复、移除重邀，乙会话不变，原凭证不复活 | I05，M1-S05 |
| AC-05 | 分别执行全局禁用、首次设密、自助改密和专用账号重置。核账号版本、全部 RT 及 SSO 撤销 | PasswordIT、SmsPasswordIT，M1-S06 |
| AC-06 | 不同 AppID 分别首绑、重复登录、单独解绑。冲突或订阅无效不留绑定和偏好。拒绝跨客户端刷新 | I02，M1-S02 |
| AC-07 | 验签后检查 sub、企业、关系、产品和 sid，客户端附加身份不生效 | I02、I03，M1-S03、M4-S01 |
| AC-08 | 预授权或登录并发建档改按企业与本次关系唯一，重复邀请回执不恢复停用 | I08，M2-S03、M4-S02 |
| AC-09 | 姓名、整号、末四位查本企有效个人，其他手机号子串不匹配，服务产品和订阅必须有效 | I08，M2-S03 |
| AC-10 | 移除后实时拒绝。历史 batch 仅展示，旧姓名和责任以 Store 原关系快照为准 | I05、I08，M2-S03、M7-S03 |
| AC-11 | 甲会话请求乙资源读、写、删，验证拒绝且乙数据未改 | I09，M2-S02、M9-I01 |
| AC-12 | 并发复兑、错误客户端、回调或 PKCE，最多一次成功，失败不新建 sid | WebSasIT，M1-S02 |
| AC-13 | 多实例轮换 JWK，验证过渡期及退役后的令牌验签 | KeyRotationIT，M1-S06 |
| AC-14 | 编码预查不占号，派生用户名冲突 409，非法编码 400，停用不释放。专用管理员首次改密且不能进业务，个人邀请不发初始密码 | I10，M2-S05 |
| AC-15 | 用时钟推进空闲七天、绝对三十天、切企和退出，校验重放和租户停用恢复 | I02，M1-S02 |
| AC-16 | 管理令牌不可访问产品。无本地授予不得访问受保护数据，基础空态保留选择、切企和退出 | I06，M1-S06、M4-S02 |
| AC-17 | 平台与租户专用管理员分别进入本入口，无订阅可管理，个人无权 | AdminBffIT，M2-S02 |
| AC-18 | 甲企同版本新旧关系、停订续订和产品启停，旧 AT、RT 均无效 | I04、I05、I10，M1-S05、M2-S05 |
| AC-19 | 两企均订阅时让甲请求乙目录，检查 Store 未发出乙企下游调用 | I08，M4-S01、M9-I01 |
| AC-20 | 原计划保留项。个人兼 IAM 管理员前提已取消，验证历史个人管理角色不能登录或续签管理入口，不加微信改密 | I06，M1-S06 |
| AC-21 | 全局退出覆盖两企两产品多设备及 Portal，旧 SSO 不得静默复用 | LogoutIT、PortalSessionIT，M1-S02 |
| AC-22 | 原计划保留项。现在由 Store 办理本产品离职，验证不影响 Q，IAM 无成员级产品开关 | I07，M7-S02、M9-I01 |
| AC-23 | 目标不可用则保留来源与偏好，成功后新旧 sid 可单独刷新退出 | SwitchTenantIT，M1-S02 |

[邀请专项](../../企业邀请与双方式登录开发计划.md)回归如下。

| 编号 | 操作与判据 | 覆盖 |
|---|---|---|
| INV-01 | 手动复制和分享，未确认不建号，旧添加入口下线 | I10，M2-S05 |
| INV-02 | 重发、过期、撤销、已消费、号码不符均拒绝，仅预览不写入 | I04，M1-S04 |
| INV-03 | 首次无密码、跨企保留凭证和绑定，并发与事务失败不留部分状态 | I04，M1-S04 |
| INV-04 | 禁用不能重邀恢复，移除须新关系，原凭证失效 | I05，M1-S05 |
| INV-05 | 零目标仅入企，多产品逐项直达，兑换成功才记偏好，停订不换企业 | I04、I10，M2-S05 |
| LOGIN-01 | 默认短信与密码共用租户规则，普通登录不建号 | SmsLoginIT、WebLoginIT，M1-S06 |
| LOGIN-02 | 专用账号凭密码进入相应后台，个人历史角色无效 | AdminBffIT，M1-S06 |
| LOGIN-03 | 验证码过期、重发、并发、跨用途和跨邀请、超限、脱敏及故障密码登录 | SmsVerificationIT、SmsUnavailableIT，M1-S06 |
| LOGIN-04 | 首次设密、修改、找回后旧会话无效，专用账号不得用员工找回 | SmsPasswordIT、PasswordIT，M1-S06 |
| LOGIN-05 | 验证存量密码、成员、订阅、微信及专用账号初始化。模拟短信与真实联验分别留证 | I01、I11，M1-S01、M2-S06 |

## 3. 运行与证据

从 IAM 根目录运行。Java 21、Maven、Docker/Testcontainers、Python 3.11（PyYAML、jsonschema、openapi-spec-validator）、Node 22.12+ 和已安装的 Web 依赖为基础前提。浏览器检查另需 Chrome、Playwright、Nginx、OpenSSL。使用隔离服务和模拟外部通道，勿连实际业务库。现有 [Web 指引](../../web/README.md) 和 [服务指引](../../server/README.md) 有环境说明。

```sh
python3 -m openapi_spec_validator docs/openapi-v1.yaml
python3 -B -m unittest discover -s docs/tests
sh deploy/tests/up_test.sh && sh deploy/tests/acl_test.sh
(cd web && npm run typecheck && npm run build)
(cd web && node --experimental-strip-types --test apps/admin/tests/*.test.mjs apps/portal/tests/*.test.mjs)
(cd web && node apps/portal/tests/pages.cjs && node apps/admin/tests/pages.cjs)
(cd server && mvn -Pintegration verify)
(cd server && mvn -Pintegration -Dit.test=PortalBrowserE2E verify)
git diff --check
```

M2-S03 在 test_store_copilot.py 分离提供方保留接口与当前消费子集。账号版邀请依据和 active-batch 在 IAM 自测中保留断言，跨仓模式改用按关系的新依据及 verify，逐项校验未移除的消费操作与依赖组件。Store 已同步后另执行以下比对。原 integration/check_contracts.py 仍使用旧小程序样例，不能单凭其退出码验收。

```sh
python3 -B docs/tests/test_store_copilot.py ../store-copilot/docs/contracts/base-platform.yaml
(cd ../store-copilot && python3 -B -m unittest discover -s docs/contracts && shasum -a 256 -c docs/contracts/SHA256SUMS)
```

记录检测版本、夹具标识、命令、退出码、执行与跳过数、失败及复跑结果、脱敏 request_id、相对时序、权限变更前后结果。核对本次启动的进程已停止和端口已释放。按环境复核真实短信、微信登录、证书轮换、Redis ACL、服务额度与延迟。按 Q14 由 Store 直发，真实收件在 WX-05 单独联验。

## 微信专项 · WX-01、WX-02

- **IW1**　同 AppID 并发首绑、换号与后台取证，模拟临期、空响应、缓存故障、替换密钥、并发旧版本拒绝和延迟响应。核实际微信调用次数、剩余秒数、普通获取、旧写阻断、不同 AppID 隔离及认证降级。
- **IW2**　独立 store-api、store-worker 证书，错误来源、同产品未授权小程序、跨产品、撤权及轮换。两路操作分别拒绝无授权请求，公网不可达。验证强刷参数、混入用户 AT、非法 JSON、超批量、重复 M、缺容量、429 与各桶隔离。
- **IW3**　历史会话升级、真实首绑、再次登录、刷新、切企、重绑和原会话迟到核对。跨企与非个人不泄露，禁用、离企、停订、保护态和数据库故障正确区分。核对模式不返回 openid，后台发送无需在线。原 JWT、登录、目录与 C04 回归不变。
- **IW4**　对照认证单独运行与消息峰值，验证工作线程、连接等待、手机号核验延迟和错误率。检查异常、URL、访问日志、审计及指标无敏感数据。导出两项 C07 正反样例和指纹，按[W01–W06](../../../integration/docs/iam-store-rbac/05-integration-acceptance.md)交接。
