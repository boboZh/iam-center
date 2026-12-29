# 智能填报接入 IAM · OpenAPI 2.1.0

2026-12-27 · 对应相邻 integration 项目的《IAM 与智能填报跨项目契约差异清单》。本文记录 IAM 提供的接口、配置和验证边界。登记值按环境领取，样例均为合成数据。联签时记录两边提交、OpenAPI 指纹及测试环境。

| 工单 | IAM 交付 | 联调方要核对的结果 |
| --- | --- | --- |
| 01、09、11 | 产品和客户端登记、发现、内网 mTLS、邀请入口、Redis 只读模板及离线检查 | 以实际登记及证书验证两端 aud、回调、受邀企业、五键和回源 |
| 16 | 回源按服务限流，单键缺失时返回完整快照。已有保护及 Outbox 补偿 | 消费方合并在途回源，分别核对命中、回源 P95/P99、429 和撤销延迟，预算待确认 |
| 20 | [Q11 已确认](open-questions.md)，新增有效成员精确核验，保留历史回填 | 按本次关系核验，验证新增、恢复、扩大管辖及单独停权 |
| 24 | 禁用保留关系，移除后重邀生成新 membership_id | 按 [Q13](open-questions.md) 核对新关系不继承原授权与职责，未结事项按原关系交接 |
| 21、22 | 按证书产品查询本次邀请依据。Portal 双方式登录、首次设密和找回，微信独立绑定 | 业务本地幂等建档、撤权不重授、零门店空态、两端旧凭证失效 |
| 23 | 已下线直接添加，生产构建只显示邀请。管理员手动分享，员工确认后加入 | 业务实施手册改用邀请，使用个人账号在产品内授权，已有成员开通其他产品无需重邀 |
| 25、26 | 提供 [OpenAPI](openapi-v1.yaml)、[跨语言规范](iam-cross-language-integration-guide.md)和[样例](tests/fixtures/store-copilot-v1.json) | WX-03 同步 2.1.0 子集及指纹，双方联验签收。[工单 26](../../integration/docs/iam-store-rbac/08-wechat-subscription.md)另按 C07 增量交付，仅 store-worker 可取微信凭据及收件映射。Store 直发，登录不提供 openid |

## 分环境配置

1. 在 IAM 登记启用的业务产品及两个客户端。产品码符合 `^[A-Z][A-Z0-9_]{0,31}$`，排除 IAM_ADMIN。FORM 仅示例。相同 product_id 下分别登记 WEB、WECHAT_MINI，记录 IAM 返回的不同 `cli_` 标识。Web 回调精确填 `{BFF_ORIGIN}/api/v1/bff/callback`（默认前缀），一次性 secret 仅交业务 BFF。微信 AppID 与实际小程序一致，AppSecret 仅提交到 IAM。两企业均检查产品、订阅起止和成员状态。
2. [公共实例配置](../deploy/clients/store-copilot/public.yml.example)仅配置签发地址。在平台管理「产品目录 → 配置入口」选择上一步登记的默认 Web 客户端，产品入口地址使用与 Web 回调同源的 HTTPS 入口，不能是回调，不含查询和片段。入口路径须与智能填报前端构建时的 `import.meta.env.BASE_URL` 完全一致，包括末尾斜杠。默认填 `https://store.example.test/`，若构建路径为 `/forms/` 则填 `https://store.example.test/forms/`。BFF_CLIENT_ID 与该产品 WEB 登记相同。IAM_ISSUER 与业务 BASE_PLATFORM_URL 使用同一公共 HTTPS 地址，不加 /api。发现路径为 `/.well-known/openid-configuration`，JWKS 固定 `/.well-known/jwks.json`。
3. [内网实例配置](../deploy/clients/store-copilot/internal.yml.example)合入单独的内网 IAM 实例，合并保留其他服务登记，共用公共实例的 issuer、数据库、Redis 及密钥。设定内网监听和防火墙，IAM 直接终止 TLS，挂载匹配内网主机的服务端证书、私钥及业务 CA。STORE_API_SOURCE_CIDR 和 STORE_WORKER_SOURCE_CIDR 填 IAM 看到的各自直连来源。STORE_API_CERT_SHA256 和 STORE_WORKER_CERT_SHA256 分别取两张叶证书 DER 摘要，使用下方命令核对。证书轮换期可登记同服务、同产品的两张证书。不要在公网 Nginx 开放 /internal。
4. 业务服务的 IAM_MEMBERS_URL 指向内网 HTTPS 根地址，两个进程独立挂载，证书、私钥及 CA 分别交给 IAM_MEMBERS_CERT、IAM_MEMBERS_KEY、IAM_MEMBERS_CA。回源、检索、批量和邀请依据复用该客户端。不可转发用户 AT、用静态头或 Web 密钥替代。Redis 使用独立 IAM_REDIS_URL。FORM 使用 form_auth_reader，其他产品见[按产品配置 ACL](../deploy/README.md#配置边界)。业务只读五类键，不读短信、绑定、SSO 或邀请上下文。
5. 复制[登记摘录](../deploy/clients/store-copilot/registration.example.json)到仓库外，用实际非敏感配置、发现响应、产品及客户端列表条目和解析后的 IAM 配置替换。services 只放当前产品的 store-api 和 store-worker 登记，按授权后的双操作样例核对。redis_reader 与 wechat_app_id 是核对字段。`config.BASE_URL` 仅供离线核对，填写前端实际构建路径（由 `VITE_BASE_PATH` 决定），省略时按 `/` 检查。禁止放密钥、令牌、完整连接串或登记成功原始响应。检查器使用默认回调前缀和上述账号命名，不连接线上服务。

```sh
openssl x509 -in store-client.crt -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1
python3 deploy/clients/store-copilot/check.py /path/to/registration.json
```

## M2 提供方与联合切换

2026-12-28 只读核对相邻 Store 的 docs/contracts/base-platform.yaml，版本为 2.0.0，未含 C07。WX-02 交付 IAM 提供方与夹具，WX-03 同步消费子集后以两边实际构建重新联签。不得绕过版本或操作比对。

[固定样例](../deploy/clients/store-copilot/identity.example.json)覆盖 C02 业务、Web 和两类管理响应，C03 回源请求、成功快照、保护与撤销分支，以及 A1 名单、目录、核验撤权前后和有无邀请依据。示例令牌占位，不可用于登录。业务响应与验签 AT 的 tenant_id、membership_id、membership_version 必须一致。令牌包中的后两项在管理端均禁止，租户管理 AT 仍保留版本。切换成功改用目标关系，刷新固定原 sid 和关系。旧偏好失效按 joined_at、tenant_id 排序回退，定向邀请不替换成其他企业。

Store 需先完成双端字段校验、会话上下文、Redis 三段成员键、五字段回源、按企业和关系隔离人员与历史数据的改造。账号不能定位某次入企。IAM 的 `info.version` 已升至 2.1.0，原文件名和接口 URL 不变。联合发布前须通过比对。保留 members/batch 展示，移出账号版邀请依据和 active-batch，换成关系版邀请依据与 verify。IAM 继续测试旧调用方。

## 调用与验收

- IAM 成功体直接返回对象、数组或 204。业务系统的 /api/v1/me、BFF 会话和业务数字码由智能填报自行维护。Web 授权使用 openid、独立 state、nonce 及 S256 PKCE，兑换和刷新使用 Basic 与表单。兑换核验 ID Token 和 nonce。小程序用 client_id 和 code 登录，409 UNBOUND_EXTERNAL_IDENTITY 的顶层 binding_ticket 在 300 秒内仅与 phone_code 提交一次。刷新用 client_id 和不透明 refresh_token。两端通过 Bearer GET /api/iam/me 读本人及候选，POST /api/auth/switch-tenant 仅发 JSON target_tenant_id。切换成功换 sid，失败保留原上下文。单端退出 POST /api/auth/logout 成功为 204。
- 一条邀请可同时包含智能填报和其他产品。员工确认后主动点击智能填报，产品页先清除 `#invitation_context=…`，安全交给同源 BFF，附在独立的一次 OIDC 授权请求中，5 分钟有效。仅授权码兑换成功才更新最近企业。无目标仅入企。入口异常、重复、过期或失去订阅时不回退其他企业，入企结果保留。邀请链接本身默认有效 7 天。
- 业务端从已验证租户和关系调用 `GET /internal/iam/tenants/{tenant_id}/memberships/{membership_id}/invitation-grant`，无查询参数或正文。核对返回的 membership_id 与 account_id。404 MEMBERSHIP_NOT_FOUND 时重新核验关系，不推断离企。非空 invitation_id 仅证明本次入企对调用产品的基础资格，同一邀请可供多个产品独立读取。新版产品按企业、关系、邀请 ID 在本地事务去重，失败可重试。null 不授定向资格。均不自动分配门店或管理员。有效目录 GET members 只返回有效个人账号和成员。POST members/batch 只回填历史，账号全局禁用时 member_status 仍可为 ACTIVE。缺乏有效在职依据时不新增或恢复业务授权，允许单独停权。移除保留原邀请及历史记录，接受新邀请另建 MEMBER，旧会话不复活。临时启停不代表重新入企。
- 按[五键及回源协议](iam-cross-language-integration-guide.md#4-redis-与回源)检查版本和 Unix 秒时间窗，开始含、结束不含。前四键 BLOCKED 优先返回 503，不回源覆盖。缺键时按完整账号、企业、关系、产品、sid 合并在途请求，POST /internal/iam/auth-state，使用同一份五项快照重新校验每个请求。普通成员和会话快照内的 membershipId 都必须匹配 AT，错误时拒绝。仅明确 404 AUTH_CONTEXT_NOT_FOUND 视为上下文失效。网关 404、缺证、来源错误、产品不符、超时或异常响应均拒绝放行，不据此清个人会话。默认回源每实例每服务每分钟 120 次，成员操作按服务和操作分别限流。观察 iam.auth.state.lookup.limited、iam.auth.state.lookup.pending 和 Outbox 积压。
- 联验准备同账号两企业、零门店与已授权员工、同产品双端及另一独立产品。按工单记录脱敏 request_id、HTTP 结果、授权时间窗、旧新会话有效性和故障恢复时间。分别测同组 20 并发缺键、异组独立、双故障和撤销传播。测试替身和真实产品分开记录，不记录凭证、手机号或完整链接。

### 工单 20 有效成员核验

- 通过 `GET /internal/iam/tenants/{tenant_id}/members` 获取本次 membership_id。授权、接任和执行前按[实时核验规则](iam-cross-language-integration-guide.md#按关系实时核验)用同一内网客户端提交 `POST /internal/iam/tenants/{tenant_id}/memberships/verify`。目录、缓存、邀请或账号匹配均不能证明某次任期仍有权限。
- 以样例 verifyRequest 比对乱序 verifyResponse 和 afterRevocation。第一人撤销后 admin_version 从 2 到 3，membership_version 不变，下一次核验必须为 false。第二人 UNKNOWN 不得当作已离企。重复、缺项、账号不符、超时和限流均须阻断相关授权，独立停权仍允许。
- 分别设置 STORE_API_VERIFY_PER_MINUTE 和 STORE_WORKER_VERIFY_PER_MINUTE。记录各入口峰值、每次去重后的批次数、重试量、P95/P99、429、最老 Outbox 积压及恢复时间。分别演练主产品和隔离产品，撤权读主库，订阅过期后禁用管理入口，续费保留原名单。确认实际证书、ACL 与限额后再联签。

### 工单 26 微信后台服务

[正反样例](tests/fixtures/wechat-c07.json) · [提供方 SHA-256](tests/fixtures/wechat-c07.sha256) · [跨语言规范](iam-cross-language-integration-guide.md#微信后台服务-c07) · [配置与回退](../server/README.md#微信内网服务与-v16-升级wx-02) · [W01–W06](../../integration/docs/iam-store-rbac/05-integration-acceptance.md)

1. 使用 2.1.0 的 C07a、C07b 和依赖组件更新消费子集。保留 M4 的 15 个操作，合计 17 个。WX-03 完成消费方更新后再运行下方跨仓比对。目标实例先完成 V16，分别核实证书、私钥、产品、具体小程序与 AppID。仅内网 store-worker 使用 C07 权限。整个后台进程均在凭据的信任范围内。IAM 不代发，API、登录、JWT、目录和小程序客户端不得接触收件映射或微信后台凭据。
2. 固定 IAM_MEMBERS_URL，经 mTLS POST，禁止重定向、查询串、用户 AT 和公网代理。按 [C07](../../integration/docs/iam-store-rbac/02-identity-contract.md) 对照样例 token、consent、delivery。正例为 request、response 配对。invalidRequest 和 invalidResponse 分别应被拒绝。单行结果是否含 openid 必须结合请求判断。按 membership_id 关联，集合不相等、重复、未知状态、错 AppID 或与意愿绑定不符均不发送。仅有意愿核对使用 SHA-256 会话引用。发送时再次解析，不能缓存旧映射或用另一个任职代替。
3. C07a 只证明小程序授权。按凭据实际剩余整秒提前过期，仅短时存于后台内存。微信明确拒绝凭据后才按版本重取一次。取证及收件接口的 400 INVALID_REQUEST、401 INVALID_CREDENTIALS、403 ACCESS_DENIED 阻断并告警。403 PRODUCT_NOT_SUBSCRIBED 跳过本次。429 RATE_LIMITED 按 Retry-After 秒退避，503 AUTH_STATE_UNAVAILABLE 和超时保留待核对状态，按窗口与预算重试。UNAVAILABLE 不代表离企或解绑。禁记请求正文、响应、凭据、openid、会话引用、含令牌 URL，APM 和队列同样适用。
4. W01–W03 复验服务隔离、证书轮换、普通取证合并、重绑和离线解析。W04、W05 由 Store 串联投递、去重与混合容量，IAM 观察服务审计、P95/P99、限流、工作线程及数据库等待。W06 按已审核的真实模板分别验证真机收件。未取得真实证据前保持真发关闭。回退先停止真发和新意愿，再撤销后台授权、清理内存凭据并处置微信侧仍有效的令牌。保留可空列，不重放结果未知或停发期间的任务。

## 复验与切换

从 IAM 根目录执行，Python 3.11 需 PyYAML、jsonschema 和 openapi-spec-validator。最后两行需要相邻消费仓库及其测试依赖。V1 样例覆盖原检查的 11 个正例，旧小程序请求与切换参数作为反例。旧版 integration/check_contracts.py 以旧请求作为来源样例，消费端迁移后会退出 2。

```sh
shasum -a 256 -c docs/tests/fixtures/wechat-c07.sha256
python3 -m openapi_spec_validator docs/openapi-v1.yaml
python3 -B -m unittest discover -s docs/tests
sh deploy/tests/up_test.sh && sh deploy/tests/acl_test.sh
python3 -B deploy/tests/gateway_test.py
(cd web && npm run typecheck && npm run build)
(cd web && node --experimental-strip-types --test apps/admin/tests/*.test.mjs apps/portal/tests/*.test.mjs)
(cd web && node apps/portal/tests/pages.cjs && node apps/admin/tests/pages.cjs)
(cd server && mvn -Pintegration verify)
mvn -f server/pom.xml -Pintegration -Dit.test=ClientServiceIT,WechatRegistrationsIT verify
(cd server && mvn -Pintegration -Dit.test=PortalBrowserE2E verify)
python3 -B docs/tests/test_store_copilot.py ../store-copilot/docs/contracts/base-platform.yaml
(cd ../store-copilot && python3 -B -m unittest discover -s docs/contracts && shasum -a 256 -c docs/contracts/SHA256SUMS)
```

发布前确认邀请、本人设密与短信找回可用，核对环境内旧调用方已迁移。同步发布管理端和后端，清理旧静态缓存，使用租户管理员核对成员集合 GET 仍可读、旧 POST 返回 405、个人密码平台重置返回 403。先核对多产品邀请依赖的 Portal 和 V11 数据库迁移，再按 [V12 至 V15 升级要求](../server/README.md#v12-至-v15-成员关系升级)完成维护窗口演练，详见[升级说明](../server/README.md#企业邀请与默认-web-入口)。回滚时保持已接受邀请、账号、成员及版本数据，隔离旧写入口，避免将不支持无密码账号的版本接入现库。恢复上一个已验证的兼容构建和环境配置后复测。
