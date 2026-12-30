# 开发进度

## 2026-12-30 17:02（北京时间） · M0-02-I 空库样本与生产方契约子集

- **变更**　从 Q25 修订后的 `3.0.0-draft.4` 生成发布 1、管理 26、内网 12 个操作的独立测试子集，保留引用组件、头、安全方案及 14 个错误码的 HTTP 映射。源文件和夹具分别记录 SHA-256。两条候选接口验证策略、用途及操作人与后台作业互斥，两条节点查询验证用途必填、无默认值、三种合法值和漏传、非法值。
- **验证**　Python 3.11.12 在主工作区运行设计检查，44 个操作、51 个模型、34 个正例和 57 个反例通过。任务工作树文档测试 79 项全部通过。JDK 21、Maven 3.9.9 下单元测试 226 项及 PlatformV2SchemaIT 通过。一次性 PostgreSQL 16 容器确认空库后依次执行基线、增量和约束样本，未重复执行 V17。保留基线 22 表，新增 17 表，样本回滚后逐表行数一致。
- **未验**　仅验证设计、夹具与隔离空库。正式 Flyway 升级链、并发、应用鉴权、缓存、巡店接入及业务 AC 留待后续卡验证。

## 2026-12-30 16:57（北京时间） · M0-01-I 首轮设计、决策和双仓验收对照

- **变更**　增加 Q18–Q25、需求、卡号与验收行的对照回归。首轮覆盖 R01–R08、R11–R14 与 13 项 AC。R09、R10 和 AC09 随 M3 后置。
- **验证**　Python 3.11 双仓工作树及主工作区草案核对通过。38 条路径、44 个操作、51 个模型、17 张表，无扫码路由和申请表。WX-03 在指定版本 `ae11d06` 核验 5 项历史指纹，当前 2.1.0 的 17 个消费操作与引用组件双向吻合。原文和历史锁未改。
- **未验**　此卡仅核对覆盖关系，未运行数据库样本或业务联验。

## 2026-12-29 15:56（北京时间） · 修复微信绑定取令牌时的 HTTP 412

- **复现**　微信开发者工具实际授权一次，IAM 在请求 stable_token 时收到 HTTP 412，统一返回 503，尚未进入手机号核验。用相同占位数据对照，长度未知时返回 412，固定长度后返回 HTTP 200 和占位 AppID 对应的 40013。
- **变更**　WechatHttp 将取令牌与手机号核验的 JSON 请求预先序列化为 UTF-8 字节并设置 Content-Length。保持响应校验和外部错误映射不变。新增 WechatHttpTest，在本机回环端口使用真实 JDK 客户端验证多字节正文长度及非分块传输。
- **测试**　新增用例在修复前复现 AUTH_STATE_UNAVAILABLE。修复后在源码一致的隔离副本中执行微信 HTTP、登录换码、手机号核验、票据、令牌缓存和登录绑定共 98 项，全部通过。修复后的真实微信占位请求已解析业务错误码。未重启用户的调试进程，已用完本次授权的一次手机号测试，修复后真实绑定仍待重启并重新授权验证。

## 2026-12-29 10:33（北京时间） · 巡店 Web 真实短信邀请联调

- **变更**　增加本机内网启动脚本和说明，使用独立 CA、回环地址和 store-api 客户端证书指纹，为 STORE_COPILOT 提供 mTLS 成员核验和授权状态查询。未改动公共网关、产品入口和 Redis ACL。
- **已验证**　用户在邀请页完成真实短信验证并确认加入，执行者点击巡店入口。授权码兑换 200，工作台刷新仍为受邀企业，IAM 有效成员与巡店邀请回执、会话一致，基础访问未自动分配角色。巡店 96 项专项测试在解除本机监听限制后通过。临时端口 9443、3001 已释放，巡店网关已恢复原 3000 服务。
- **范围**　使用内网回源，未测试巡店直读 IAM Redis。再次本地运行需启动内网实例，并重启巡店后端加载新配置。

## 2026-12-29 10:12（北京时间） · 平台产品目录维护默认 Web 客户端与产品入口地址

- **变更**　新增 V17 迁移和产品目录「配置入口」。平台管理员可选择同产品已登记的 Web 客户端，成对保存或清空入口。保存、邀请预览和接受均校验 HTTPS 同源及回调限制。移除 Spring 入口映射读取和部署样例中的维护项，同步 OpenAPI、SQL 基线、业务说明、Store 登记摘录及检查脚本。
- **升级**　各环境先保留旧值，迁移并发布后在产品目录补录。旧配置不会自动导入。缺少有效入口时仍可入企，仅对应产品无法直接进入。
- **验证已完成**　前端构建、225 项单测、40 项产品与邀请等专项集成及 59 项文档契约测试通过。调整校验时机后复测产品、邀请和架构通过。首次 Chrome 产品测试定位下拉框超时，补充无障碍名称后，产品目录及邀请接续两项联测通过。单独展示完整客户端标识后复测产品目录通过，核对 320 至 1280 像素布局及数据库保存结果。测试使用本地模拟产品入口，未改动实际环境数据。测试容器均退出，已核对日志端口释放。

## 2026-12-28 14:21（北京时间） · WX-01 审查修复，微信首绑凭据失效恢复

- **变更**　WechatPhoneVerifyProvider 在微信明确拒绝调用凭据时反馈本次版本。WechatAccessTokens 和 WechatTokenCache 核对版本与原密文后清除旧值，下一次请求沿用共享租约与五秒冷却。当前首绑仍返回 503，票据不可复用，不重发手机号授权码。同步 server/README.md，未改接口、迁移或登录策略。
- **验证**　基线单测初次受沙箱监听限制，4 项报错。允许本地测试替身后，基线全量 222 单测、769 集成通过。隔离副本新增 WechatLoginIT 回归，修前第二次首绑沿用已拒凭据，未按预期重新取证，测试失败。修复后 `mvn -f server/pom.xml -Pintegration -Dtest=WechatPhoneVerifyProviderTest -Dit.test=WechatLoginIT,WechatAccessTokensIT,InternalWechatIT -DforkCount=2 verify` 通过 31 单测、60 集成，零跳过。覆盖新票据恢复、迟到拒绝、并发合并、冷却和反馈故障。核对 120 个日志端口已释放，临时容器退出。完整放行结果见本轮审查记录。
- **待验**　使用微信替身。WX-05 的真实证书、容量与真机收件仍需实际环境和审核模板，本轮未真发。

## 2026-12-28 14:13（北京时间） · WX-02 第四阶段，提供方交接与 IW2–IW4 完成

- **交付**　以 c208dfd 和现有 WX-01 工作树为基础。按兼容增量将 [OpenAPI](docs/openapi-v1.yaml) 升至 2.1.0，62 条路径、68 个操作。逐项对比原操作及组件完全一致。更新跨语言规范、业务流程、契约复核、[Store 交接手册](docs/store-copilot-integration.md#工单-26-微信后台服务)、server 和 deploy 说明。deploy/clients/store-copilot 分开示范 store-api、store-worker 的指纹、来源、核验及微信容量，check.py 与契约测试校验登记。LogRedactor 补会话引用、绑定与版本字段。见[正反样例](docs/tests/fixtures/wechat-c07.json)和[指纹清单](docs/tests/fixtures/wechat-c07.sha256)。OpenAPI SHA-256 为 `8fde1357ce6fd668a6d84abda4e27e895e30f605878cee567db2b3f6e01c8998`。
- **IW2、IW3**　InternalWechatIT 追加同产品第二个已登记小程序、跨产品、停用、收件桶独立超限及空闲过期。网关临时 TLS 验证认证站和管理站对两条内网 POST 均 404，查询值未进日志。隔离目录用 `git archive HEAD server/src server/pom.xml` 提取旧服务，保留原 Java 代码，仅追加 V16 迁移，`mvn -f server/pom.xml -Pintegration -Dtest=RefreshTokenStoreTest -Dit.test=WechatLoginIT,SwitchTenantIT,RefreshTokenIT verify` 通过 1 单测、83 集成，覆盖旧版首绑、登录、刷新与切企。回切仅验证隔离环境，不代表生产回退演练。
- **IW4 对照**　采用 C06 的 3 秒作为本地首绑 P99 上限，认证错误目标 0。首次采样误用 Tomcat 方法，1 项报错，未计为通过。改取当前版本线程池活跃数，`mvn -f server/pom.xml -Pintegration -Dtest=WechatServiceAccessTest,LogRedactorTest -Dit.test=InternalWechatIT#phoneBaselineAndMixedPeak verify` 9 单测、1 集成通过。微信传输用替身，本机 HTTPS 预热 5 次，各组 100 次首绑，混合组另有 200 次取证、200 次解析。P95/P99 单位 ms，手机号 5.36/7.60 → 8.01/15.04，首绑 36.21/45.21 → 91.10/114.16，取证 27.04/45.96，解析 30.25/65.26。忙线程和活跃数据库连接峰值均从 1 到 3，等待采样峰值 0，两组后台线程各最多 1，合计一次上游取证。两组首绑与 C07 均零失败、零 429。全量并行复跑混合组首绑 P99 90.11 ms，连接等待采样峰值 1，不能外推到真实环境。
- **回归完成**　Java 21、Maven 3.9.9、PostgreSQL 16.16、Redis 7。通用单测通过后，`mvn -f server/pom.xml -Pintegration -DforkCount=2 verify` 222 单测、769 集成，零失败、零跳过，含 InternalWechatIT 9 项及 WechatLoginIT 37 项。专项与全量有重叠。冲突测试请求前缀 94fdc091。沿用离线 Python 3.11，`python3 -B -m openapi_spec_validator docs/openapi-v1.yaml`、`python3 -B -m unittest discover -s docs/tests` 58 项、`python3 -B deploy/clients/store-copilot/check.py deploy/clients/store-copilot/registration.example.json`、`shasum -a 256 -c docs/tests/fixtures/wechat-c07.sha256` 5/5、`python3 -B deploy/tests/gateway_test.py && sh deploy/tests/up_test.sh && sh deploy/tests/acl_test.sh`、git diff --check 通过。以上最终命令均退出 0。核对 34 个变更链接、日志与审计脱敏、指标标签及新增文件空白。测试容器、网关与临时服务均已关闭，日志提取的 152 个端口无监听。
- **范围与待验**　无冻结契约偏差。不改 plan.md、Store、业务页面或真实环境。Store 消费契约只读核实仍为 2.0.0、15 条路径，WX-03 同步 C07 后再做 17 条路径的跨仓比对，未联签。WX-05 仍须用实际证书、环境容量、审核模板与真机验证同意、拒绝、收件及跳转。本轮无真实材料，未发送微信消息。

## 2026-12-28 14:04（北京时间） · WX-02 第三阶段 B，C07b 收件人与意愿核对

- InternalWechatController、WechatRecipients 复用 MemberReadAccess.readEligibility 的只读可重复读事务，按租户和个人任职关联当前绑定，意愿分支只匹配有效同客户端会话、四版本和快照 ID，投递分支不要求在线。InternalJson 提取内网规范 UUID 和有界数组读取，原成员控制器共用。同步 OpenAPI 片段、wechat-c07.json、test_wechat_c07.py。
- `mvn -f server/pom.xml test` 222 项、`mvn -f server/pom.xml -Pintegration -Dtest=WechatServiceAccessTest,ArchitectureTest -Dit.test=InternalWechatIT,InternalMembersIT,WechatLoginIT -DforkCount=2 verify` 9 单测、66 集成通过。离线 OpenAPI 与 56 项契约通过。InternalWechatIT 用 mTLS、模拟微信和真实签发事务检查首绑、跨企业切换、重绑、迟到核对、撤销与离线投递。200 项成功，重复或 201 项 400；外企、非个人、禁用、旧任职、空快照不可用，保护和故障整批 503，停订 403。EXPLAIN ANALYZE 验证先限定候选再取摘要，未顺扫会话表。审计与日志未检出模拟凭据、会话引用或 openid。以上退出 0、零跳过，git diff --check 通过，6 个日志端口已释放。无契约偏差，交接和混合验证待第四阶段。

## 2026-12-28 14:01（北京时间） · WX-02 第三阶段 A，C07a 内网取证

- InternalWechatController 严格流式解析，复用 InternalMemberSecurity 规范 UUID、WechatRegistrations 和 WX-01 后台取证。按产品及具体小程序授权，不要求租户，返回剩余秒数和不透明版本。同步 OpenAPI 片段、wechat-c07.json 与 test_wechat_c07.py。已按方案通过微信官网现行路径核对普通取证、订阅申请与发送文档。
- `mvn -f server/pom.xml test` 222 项、`mvn -f server/pom.xml -Pintegration -Dtest=WechatServiceAccessTest -Dit.test=InternalWechatIT,WechatAccessTokensIT,WechatRegistrationsIT -DforkCount=2 verify` 4 单测、16 集成通过，离线 OpenAPI 与 55 契约通过，均退出 0、零跳过。InternalWechatIT 的首次取证、同版拒绝、旧版迟到三次调用合计两次上游取证。错误产品、未授权、停用、重复键、强刷、额外字段被拒，异常与审计无测试凭据。git diff --check 通过，日志端口已释放。无偏差，统一版本与指纹待第四阶段。

## 2026-12-28 13:59（北京时间） · WX-02 第二阶段，内网服务授权与独立容量

- MemberServiceIdentity 与 InternalMemberSecurity 按叶证书和直连来源识别服务，两条内网路径仅放行获授权的 store-worker，保留操作、服务、产品和租户上下文，拒绝查询串和用户 AT。WechatServiceAccess 按操作分配客户端清单、服务级 Redis 限额、无队列线程池和等待超时，分操作记录耗时与结果，沿用服务审计。ClientIds 与 WechatRegistrations 共享标识校验。
- `mvn -f server/pom.xml test` 221 项通过。补撤权测试后 `mvn -f server/pom.xml -Pintegration -Dtest=MemberServiceIdentityTest,WechatServiceAccessTest -Dit.test=InternalWechatIT,InternalMembersIT,AuthStateLookupIT -DforkCount=2 verify` 9 单测及 36 集成通过。MemberServiceIdentityTest、WechatServiceAccessTest、InternalWechatIT 覆盖错误来源、撤权、空清单、缺额度、超时与满载，三张临时客户端证书区分 API 和后台，两个后台指纹计数同为每操作 2 次，取证桶置满后两证均 429，解析桶未受影响。离线 Python 3.11 契约 54 项通过，命令退出 0，零跳过。git diff --check 通过，日志端口已释放。无契约偏差，本阶段仅验证入口与授权，成功业务响应留下一阶段。

## 2026-12-28 13:57（北京时间） · WX-02 第一阶段，会话绑定快照

- V16__wechat_binding_snapshot.sql 和 docs/iam-v1.sql 增加可空历史快照与小程序约束，无绑定外键。WechatIdentities、WechatLoginService、WechatBindingService 在签发事务复核原绑定行或取首绑新 ID。RefreshTokenStore 切企复制来源，刷新保留。登录、JWT 与归档字段不变。
- Java 21、Maven 3.9.9。首次沙箱禁止短信替身监听，4 项 Socket 报错。授权重跑 `mvn -f server/pom.xml test` 217 项通过，`mvn -f server/pom.xml -Pintegration -Dtest=RefreshTokenStoreTest -Dit.test=MembershipMigrationIT,WechatBindingTicketsIT,WechatLoginIT,SwitchTenantIT,RefreshTokenIT,WebSasIT -DforkCount=2 verify` 1 单测、133 集成通过，均退出 0、零跳过。MembershipMigrationIT 比较 V16 基线，V15 旧写法升级前后两条 ACTIVE 小程序会话快照均空，Web 非空被拒绝。WechatLoginIT、WechatBindingTicketsIT 核首绑、登录、同微信重建、旧快照及空快照刷新切企、并发解绑、失败回滚。冲突请求前缀 10207f0a。git diff --check 和迁移段比较通过，12 个日志端口无监听。无契约偏差，C07 与执行计划留后续阶段。

## 2026-12-28 13:49（北京时间） · WX-01 第三阶段，资源隔离、降级与 IW1 完成

- **实现与核对**　WechatTokenSettings、WechatStableTokenClient、WechatAccessTokens、WechatTokenCache 分设认证与后台的并发额度和 HTTP 客户端，限制 Redis 等待及认证直取频率。补固定维度的计数和耗时指标，异常与敏感对象不输出凭据。旧版本拒绝遇临期但仍可用的新值也直接复用。server/README.md、deploy/README.md 和 deploy/tests/acl_test.sh 更新配置与权限核对。沿用 IAM 私有授权，两个产品读者均不可单读或批读缓存、租约及冷却键。
- **IW1 实测**　WechatLoginIT、MockWechatServer 用模拟微信 HTTP 串联首绑、第二次手机号核验和后台取证。正常合计 1 次 stable_token、2 次手机号交换。损坏缓存时后台失败且取证 0 次，手机号普通直取 2 次、手机号交换 2 次，均只绑定 1 行，旧票据不可复用。WechatAccessTokensIT 验证降级第 3 次受限、缓存恢复、写回失败不重复取证、慢命令、错误密文归属、后台满载仍能核验手机号。脱敏告警请求前缀 435f8178、b30d7e16，日志未检出模拟凭据。
- **回归完成**　`mvn -f server/pom.xml test` 217 项，沿用第二阶段定向命令 40 单测、46 集成。补跨登记密文及临期旧版本断言后跑 `mvn -f server/pom.xml -Pintegration -DforkCount=2 verify`，217 单测及 758 集成通过（含共享凭据 11 项、微信登录 35 项），零失败、零跳过。专项与全量有重叠。沿用 M2-S02 离线 Python 3.11，`python3 -B -m openapi_spec_validator docs/openapi-v1.yaml` 和 `python3 -B -m unittest discover -s docs/tests` 54 项通过，OpenAPI 指纹与 M2 审查记录一致。`sh deploy/tests/up_test.sh && sh deploy/tests/acl_test.sh`、`git diff --check` 和新增文件空白检查通过。以上均退出 0。测试服务、临时 Redis 和 Testcontainers 均退出，核对 127 个测试端口无监听，未动其他服务。
- **范围**　WX-01 已完成，无冻结契约偏差。并发、超时和降级默认值见[服务配置](server/README.md#共享微信调用凭据wx-01)，仅为本地验证起点。凭据缓存故障降级不绕过票据、限流与授权检查。无页面、接口或业务 DDL 变更。WX-02 内网接口、混合峰值验证和 WX-05 真实证书、容量、微信真机收件均未执行，需对应后续任务及真实环境。

## 2026-12-28 13:40（北京时间） · WX-01 第二阶段，共享凭据与并发控制

- WechatAccessTokens、WechatTokenCache 复用 WechatRegistrations 的登记、指纹与产品复核。按登记和 AppID 隔离密文，使用随机版本、临期抖动、租约和原值比较，拒绝旧写。WechatBindingService 传入按需取证上下文，WechatPhoneVerifyProvider 校验授权码后再获取凭据。无新增 HTTP、SQL 或登录字段。
- `mvn -f server/pom.xml test` 217 项，`mvn -f server/pom.xml -Pintegration -Dtest=WechatPhoneVerifyProviderTest,WechatCodeExchangeTest -Dit.test=WechatAccessTokensIT,WechatLoginIT,WechatRegistrationsIT -DforkCount=2 verify` 40 单测、40 集成，均退出 0、零跳过。WechatAccessTokensIT 用两个服务实例共享隔离 PostgreSQL 16、Redis 7，模拟上游并计数。两次手机号取证与一次后台冷启动合计 1 次，同版本并发拒绝再取 1 次，旧版本迟到再取 0 次。7200 秒扣除 1234 ms 剩 7198 秒，核对密文、TTL、临期、跨 AppID、密钥替换、产品停用、租约失效与事务外调用。WechatLoginIT 完整首绑用微信替身，冲突告警请求前缀 499bcd77。日志未见测试凭据。git diff --check、新文件空白检查通过，本轮容器和监听已退出。无契约偏差，故障降级与全量验证留第三阶段。

## 2026-12-28 13:37（北京时间） · WX-01 第一阶段，普通取证

- 从 WechatPhoneVerifyProvider 拆出 WechatStableTokenClient 和 WechatHttp，微信取证固定普通模式，按请求开始时间扣除网络耗时并校验剩余整秒。WechatCodeExchange 复用客户端构造，MockWechatServer 与手机号用例补有效期、异常与脱敏。无登录响应和数据结构变更。
- 基于 c208dfd 工作树，Java 21.0.6、Maven 3.9.9。初次沙箱禁止写 Maven 元数据，授权重跑 `mvn -f server/pom.xml test` 通过 217 项。`mvn -f server/pom.xml -Pintegration -Dtest=WechatPhoneVerifyProviderTest,WechatCodeExchangeTest -Dit.test=WechatLoginIT verify` 通过 40 单测、33 集成，均退出 0、零跳过。核对首绑失败回滚、票据消费、跨 AppID 绑定与再登录。绑定冲突测试请求前缀 2c60160a。git diff --check 通过，临时容器及监听已退出。共享缓存与故障降级留后续阶段。

## 2026-12-28 13:31（北京时间） · 工单 26 微信订阅消息设计与排期

- **文档已完成**　更新 [Q14](docs/open-questions.md)、[技术与接口设计](docs/iam-store-rbac/03-api-design.md)、[WX-01、WX-02 任务](docs/iam-store-rbac/04-development-plan.md)和对应测试。IAM 共享小程序凭据，按服务身份、操作和客户端授权后台核对绑定与解析收件人，保持登录响应不变。详见[跨仓方案](../integration/docs/iam-store-rbac/08-wechat-subscription.md)。
- **验证范围**　IAM OpenAPI 校验与 54 项现行契约测试通过，提供方文件指纹未变。已核对新增链接和任务依赖。仅变更文档，未实现新增接口、迁移或 Worker，未进行混合压测及真发。真实证书、三类模板审核和小程序真机收件按 [WX-05](../integration/docs/iam-store-rbac/05-integration-acceptance.md) 单列待验。

## 2026-12-27 21:35（北京时间） · IAM–Store RBAC M2 审查修复与回归

- **契约与交接**　按 [Q15](docs/open-questions.md) 将 IAM OpenAPI 升至 2.0.0，保留文件名与 URL。同步接入规范、业务流程和交接说明。消费子集比对增加版本和操作引用的全部认证方案。新版 SHA-256 为 `7f115fa36f1f51a6afc6d3484f2217796eaafd8fac674dc5265b810ce2e4764c`。Store 在 M4 跟进，未联签。
- **名单管理**　名单 PUT 严格按 UTF-8 解码。锁内复核区分管理资格不符与保护态，后者返回 503。名单变更及离企联撤分批更新版本、授权和逐人审计，逐项核对影响行数。页面按入企关系匹配在册搜索结果，显示脱敏号码与关系标识，支持同名人员核对。关闭或到期后丢弃旧保存、冲突回读和解锁操作。
- **复现与修正**　旧构建复现非 UTF-8 写入成功、保护误报 403、未批处理、同名无法核对、旧响应解除新弹窗锁。首次专项复测发现计数包含 JDBC 内部重载、取消按钮定位重名，已修正测试并复测。初始全量测试 Redis 随机端口与已有 Cursor 监听冲突，3 项报错。ACL 首次受沙箱套接字限制。均在隔离环境重跑通过。
- **验证完成**　server 下 `mvn -Pintegration -DforkCount=2 verify` 通过 204 单测和 745 集成，独立同源副本 `mvn -Pintegration -Dit.test=PortalBrowserE2E verify` 通过 25 浏览器用例，均零跳过。OpenAPI 校验、54 项 Python 契约测试、登记摘录、部署与 ACL 脚本、web 类型检查与构建、9 项 Node 测试、Portal 和管理页面测试通过。核对 390 和 1280 像素截图、同名撤销和 200/409/500 迟到响应。提供方导出 15 路径样例 16 项通过，版本和 Client 漂移均被拒绝。测试临时容器已退出，原有 6 个容器和 Cursor 未动，测试服务无残留监听。
- **待联验**　M4 消费仓比对、真实部署容量与通道联签及 M9-I01 双仓体验沿用下方 M2-S06 待验范围。本次只验证 IAM 提供方。

## 2026-12-27 21:16（北京时间） · IAM–Store RBAC M2-S06 提供方契约与联验

- **实现**　现行跨语言规范、业务流程、契约复核、Store 接入手册和 server、web、部署 README 对齐 A1 和 C01–C06。deploy/clients/store-copilot 下 identity.example.json 交付名单、按关系核验、撤销前后与定向依据夹具。internal.yml.example、registration.example.json、check.py 和 test_store_copilot.py 核对独立核验额度与样例。InternalMembersIT 串联管理写入和产品证书读，MembershipMigrationIT 验证含历史数据的 V11 至 V15。无额外 DDL 或路由，无冻结契约偏差。
- **版本与升级**　基于 b5106dd 工作树，Java 21.0.6、Maven 3.9.9、PostgreSQL 16.16、Node 22.22.0、Python 3.11。OpenAPI 60 路径 66 操作，SHA-256 为 5f52dcd23393f2dccfeffa528ff1bfc7e2bd7d06a67bbdee34a0bf8c0d859e18。V15 增量与 SQL 基线对应段相同，空库升级与七表元数据核对通过。隔离 V11 夹具 pg_dump / pg_restore 前后版本、账号、成员、会话、RT、偏好、邀请计数均为 11/4/3/4/5/2/2。原夹具经 V12 撤销 3 个旧租户会话和 4 条 RT，清理后升 V15，原数据一致，名单版本 1、授权 0，重复迁移 0 项。
- **采样**　末次隔离复测，名单版本 2、3、4 的管理响应后，下一次 mTLS 读取依次为 true、false、true，分别耗时 20.306、28.647、13.098 ms。移除后重入管理员为 false。4 并发共 37 批，每批 200 项（1 已知、199 未知），客户端 P95/P99 为 18.651/22.827 ms，测试额度 37，下一批 429（request_id 前缀 ba205d7f），目录仍 200。V12 Outbox 初始 3 条，注入 Redis 失败，目标重试计数 1，最老积压 578 ms，恢复后主动重试到清零 12.738 ms，旧值迟到未复活。
- **后端验证完成**　mvn -f server/pom.xml test 204 项。在 server 执行 mvn -Pintegration verify（204 单测、742 集成）、mvn -Pintegration -Dit.test=ClientServiceIT,WechatRegistrationsIT verify（14 专项）、mvn -Pintegration -Dit.test=PortalBrowserE2E verify（25 浏览器）。核对无 FORM 登记、禁止手填、冲突回滚、轮换、无 status、跨客户端隔离和停用重放。补充脱敏请求标识及积压计时后，mvn -Pintegration -Dtest=ArchitectureTest -Dit.test=InternalMembersIT,MembershipMigrationIT verify 再过 5+28 项。均退出 0、零跳过，专项与全量有重叠。
- **其他验证完成**　沿用 S02 离线 Python 环境和 S04 NODE_PATH。python3 -m openapi_spec_validator docs/openapi-v1.yaml、python3 -B -m unittest discover -s docs/tests（52 项）、python3 deploy/clients/store-copilot/check.py deploy/clients/store-copilot/registration.example.json、sh deploy/tests/up_test.sh && sh deploy/tests/acl_test.sh 通过。web 下 npm run typecheck && npm run build、node --experimental-strip-types --test apps/admin/tests/*.test.mjs apps/portal/tests/*.test.mjs（9 项）、node apps/portal/tests/pages.cjs && node apps/admin/tests/pages.cjs 通过。git diff --check 与新文件空白检查通过。以上均退出 0。本轮日志 169 个端口无监听，Testcontainers 无运行容器。
- **联合发布依赖，未验**　只读核对相邻 Store 仍使用账号版邀请依据、active-batch 和二段成员键。用提供方临时导出的 15 操作子集测试比对器，14 项通过，篡改上限及加回旧路径两个反例均如期退出 1。未将临时样例作为双方比对。待 M4 同步后按 I11 跑相邻契约、消费测试与 SHA256SUMS。未接真实环境，实际拓扑的恢复演练、双端登记、证书轮换、双产品隔离、Redis ACL、回源与核验峰值、重试额度、时延预算、真实短信和微信通道待联签。本机采样不作为上线容量。两仓完成后在 M9-I01 集中验收建租引导、名单编辑和撤权后业务体验。

## 2026-12-27 21:03（北京时间） · IAM–Store RBAC M2-S05 建租订阅引导与邀请直达回归

- **实现**　Tenants.vue 以创建响应中的 tenant 进入订阅引导。Credentials.vue 保留一次性凭证和复制，关闭后清除。Subscriptions.vue 可开通或跳过，开通失败保留租户。邀请默认全选、手动清空和逐项直达沿用已有页面。
- **核对**　tenants.cjs、journey.cjs、invitation.cjs 与 PortalBrowserE2E 核对编码并发冲突、关闭凭证、跳过零订阅、失败重试开通、无效入口与成功入口并存，数据库无自动指定。SubscriptionServiceIT、InvitationIT 补重购沿用原行和名单版本、起始与截止秒、恢复后直达。无契约偏差。体验留 M9-I01。
- **测试完成**　`mvn -f server/pom.xml test` 204 项，web 下 npm run typecheck、npm run build 和 node apps/portal/tests/pages.cjs && node apps/admin/tests/pages.cjs 通过。沿用 S04 NODE_PATH，`mvn -f server/pom.xml -Pintegration -Dit.test=TenantServiceIT,SubscriptionServiceIT,ProductServiceIT,InvitationIT,PortalBrowserE2E verify` 204+85 项零跳过通过，含 25 项浏览器。git diff --check 通过，日志 11 个端口含网关均释放。

## 2026-12-27 20:59（北京时间） · IAM–Store RBAC M2-S04 租户产品管理页面

- **实现**　App.vue 增租户产品入口。api.ts、SubscribedProducts.vue 实现有效期、完整保留名单和分页候选，按关系保留跨页选择。保存前重读，版本冲突展示变化并等待再次确认，写入未确认只回读。到期关闭入口，读取失败保留草稿并可重试。
- **核对**　pages.cjs、subscribed-products.cjs 用同一浏览器上下文两标签验证跨页、多选、暂停、清空、旧请求、409 与 500、续费和零订阅，检查 1280 和 390 像素截图及提交数据。模拟同源 BFF，无契约偏差。实际用户操作体验留 M9-I01。
- **测试完成**　`mvn -f server/pom.xml test` 204 项，web 下 npm run typecheck、npm run build 通过。NODE_PATH 使用本机 Playwright，node apps/admin/tests/pages.cjs 初次宽度检查同时选中隐藏退出框，改为可见对话框并补迟到响应测试后重建复测通过。git diff --check 通过，浏览器退出，未启动开发服务。

## 2026-12-27 20:54（北京时间） · IAM–Store RBAC M2-S03 关系目录、实时核验与邀请依据

- **实现**　InternalMemberController 分离目录与旧 batch，InternalMembershipController 按租户、服务产品和关系做只读核验及本次邀请读取。InternalMemberSecurity 注册独立审计动作，MemberReadAccess 按 iam.internal.verify.per-minute.<服务 ID> 分配核验额度，未配置拒绝核验，不借用目录额度。ErrorCode、OpenAPI、消费子集比对、夹具及 mTLS 用例同步。
- **核对**　合成双产品证书与错误来源，单项与 200 项各一次人员查询，含禁用、移除和未知混合，已知八字段，未知两字段。撤销后下一次读为 false 和版本 3，停订 403，失效依据 404，无目标 200 null。限流 429 与依赖失败 503 分开。额度 37 和 11 只用于测试，无契约偏差，实际容量待联签。
- **测试完成**　`mvn -f server/pom.xml test` 204 项。首轮 SQL 计数重复统计 JdbcTemplate 内部重载，改为统计业务入口后 `mvn -f server/pom.xml -Pintegration -Dit.test=InternalMembersIT,AuthStateLookupIT,InvitationIT,SecurityAuditIT verify` 204+63 项零跳过通过。按 S02 离线环境跑 50 项契约测试及 OpenAPI 通过，git diff --check 通过，16 个日志端口无监听。

## 2026-12-27 20:48（北京时间） · IAM–Store RBAC M2-S02 租户有效产品和管理员名单接口

- **实现**　SubscribedProductController、AdminSecurity、AdminAccess、AdminJson、AdminAuditRoute 实现租户范围和请求审计。ProductAdminService 按快照读取有效产品及保留名单，GET/PUT 共用名单结构。同步 OpenAPI、test_member_responses 与 HTTP 测试。复用已有 BFF 同源校验。
- **核对**　AdminBffIT 验证空名单、指定、缺 Origin/CSRF、过期空列表和拒绝。ProductAdminApiIT、AdminApiIT 核实越权、过时写入、暂停保留、保护、重复键、Accept 拒绝及提交后断连返回 500，GET 确认只增一次。审计通过 request_id 关联。无契约偏差。
- **测试完成**　`mvn -f server/pom.xml test` 203 项，`mvn -f server/pom.xml -Pintegration -Dit.test=ProductAdminApiIT,AdminApiIT,AdminBffIT,SubscriptionServiceIT verify` 203+101 项零跳过通过。沙箱限制 uv 缓存写锁，经允许在离线环境 `uv run --offline --python 3.11 --with pyyaml --with jsonschema --with openapi-spec-validator python3 -B -m` 下跑 unittest discover -s docs/tests（48 项）及 openapi_spec_validator docs/openapi-v1.yaml 通过。git diff --check 通过，9 个日志端口无监听。

## 2026-12-27 20:44（北京时间） · IAM–Store RBAC M2-S01 管理员授权表与离企联撤

- **实现**　V15__product_admin.sql 与 docs/iam-v1.sql 增授权表、复合外键、局部索引及名单版本。ProductAdminService 锁定账号、租户、产品、订阅、关系和授权，按差分写入。TenantAdminAccess 复用专用账号和会话复查。MemberService 正式移除按产品顺序联撤，MembershipAudit 同事务逐项记版本及原因。未开放路由。
- **核对**　ProductAdminServiceIT 检查首次授予 2、撤销 3、再授 4，多人清空名单只升一次。禁用保留，移除含停订产品，重入不继承，其他企业、人员和订阅授权版本不变。并发移除无残留，审计故障整体回滚。MemberServiceIT 调整构造，MembershipMigrationIT 对比 V15 与基线七表。无契约偏差。
- **测试完成**　`mvn -f server/pom.xml test` 203 项，`mvn -f server/pom.xml -Pintegration -Dit.test=ProductAdminServiceIT,MemberServiceIT,SubscriptionServiceIT,MembershipMigrationIT,SecurityAuditIT verify` 203+34 项零跳过通过。git diff --check 通过，隔离测试已退出，日志中 10 个端口无监听。

## 2026-12-27 20:26（北京时间） · 成员操作会话期限与邀请加载失败

- **变更**　成员操作取得管理员会话共享锁后再核对空闲与绝对截止时间。邀请产品读取失败时暂停新建提交，重试后保留仍有效的选择。成功读取空列表或手动取消全部产品仍可仅入企，撤销和重新生成不受影响。
- **回归测试已完成**　首批全量验证通过，含 Java 203 项单测及 748 项集成与浏览器测试、47 项契约测试、OpenAPI、部署脚本、前端 9 项单测、类型检查、构建及两站模拟页面。第二批在隔离副本复现会话等待跨期和产品加载失败后仍可提交。修复后 MemberServiceIT 锁等待与 AdminApiIT 授权读取超时 4 项通过。管理站副本首次构建缺少 Portal 共享图片，补齐同版本资源后构建与 Chrome 模拟页面通过，覆盖首次加载失败、订阅失效后刷新失败、重试、手动取消及空列表。未使用真实业务数据。

## 2026-12-27 20:20（北京时间） · M1、邀请和短信审查修复

- **成员管理**　按 A1 拒绝容器未完整解析的查询。归属、成员及操作者会话的权威读取超时返回 503，写入结果未确认仍返回 500。联撤按 sid 排序加锁，批量撤销会话和 RT、核实结果并登记 Outbox。提交后同步尝试前 8 个会话，其余由现有补偿任务发布。成员状态及版本保护仍覆盖整个关系。
- **邀请和配置**　预览、入企提交后各自批量核对产品和登记，接续复查本次邀请、成员、订阅和保护，保留独立入口及消费和兑换复核。恢复示例中真实短信默认关闭。按已确认的 Q13 更新交接说明，修正跨语言建档键、用户上下文与管理路径的操作主体。
- **回归测试已完成**　用相同新增用例对比修复前副本和修复后代码。AdminApiIT、RefreshTokenIT、InvitationIT 定向 10 项由 8 项失败转为全部通过，ArchitectureTest 5 项通过。2 和 12 个会话的撤销事务分别从 9 和 49 条 SQL 降至 5 条。1 和 5 个产品的已登录预览从 4 和 16 条降至最多 3 条，提交后接续也各不超过 3 条。检查了部分撤销回滚、后台补发、保护态及拒绝后数据不变。示例开关和建档参数检查修前失败，修后通过。未触发真实短信或修改部署库。M2 和跨仓集中验收仍按原计划执行。

## 2026-12-27 20:16（北京时间） · IAM–Store RBAC 用户集中验收约定

- **变更**　[开发规则](AGENTS.md)和[任务卡](docs/iam-store-rbac/04-development-plan.md)明确逐卡自测及技术核对由执行者完成。仅用户能做的体验检查记录后合并到 [M9-I01 联验](../integration/docs/iam-store-rbac/05-integration-acceptance.md)。
- **验证**　仅核对文档链接、任务前置与两仓规则一致性，未运行业务测试或用户验收。

## 2026-12-27 19:59（北京时间） · IAM–Store RBAC M1-S06 身份契约与升级回归

- **实现**　OpenAPI、SQL 基线、跨语言接入规范、业务流程、Store 接入手册、契约复核及 server/README.md 对齐 V12–V14、A1、C02 和 C03。新增 [identity.example.json](deploy/clients/store-copilot/identity.example.json) 固定业务、Web、管理、回源、保护和撤销样例。docs/tests 核对样例、响应分支、上限与字段禁用。MembershipMigrationIT 在独立 schema 比较基线和 V14 五张表的列、约束和索引。邀请浏览器测试核对三次兑换的关系 ID 和版本。
- **验证**　mvn -f server/pom.xml test 203 项通过，mvn -f server/pom.xml -Pintegration verify 全量 203+712 项零跳过通过。基线比对在全量进程启动后新增，另用 clean -Pintegration -Dtest=ArchitectureTest -Dit.test=MembershipMigrationIT,PortalBrowserE2E verify 验证。7 项迁移通过，25 项浏览器用例中 24 项通过，1 项仍等待无手机号管理员看到确认加入。按现有身份提示修正旧断言，使用 -Dit.test=PortalBrowserE2E#adminInvitation,MembershipMigrationIT 复测 5+8 项零跳过通过。浏览器沿用 S05 的 NODE_PATH。无新增产品流程。
- **复核**　按 S02 离线环境运行 python3 -m openapi_spec_validator docs/openapi-v1.yaml、python3 -B -m unittest discover -s docs/tests（46 项），Web 的 node --experimental-strip-types --test apps/admin/tests/*.test.mjs apps/portal/tests/*.test.mjs（9 项）、node apps/portal/tests/pages.cjs 及 git diff --check 均通过。测试进程和清理容器已退出，日志中 114 个临时端口无监听。其他项目新启动的 PostgreSQL 51896 未干预。
- **发布依赖**　IAM 提供方 M1 无冻结契约偏差。只读核对相邻 Store 仍使用旧令牌包、两段成员键和四字段回源，待双端同步、人员及历史按关系隔离。M2 才交付产品管理员联撤、C04 精确核验与新邀请依据。未执行跨仓联签、真实环境迁移、部署库备份演练或性能验收，禁止据此放行。

## 2026-12-27 19:48（北京时间） · IAM–Store RBAC M1-S05 成员管理与会话撤销

- **实现**　V14 和 SQL 基线验证会话范围。MemberService 在两轮校验中复核操作者、sid、归属与预期版本。RefreshTokenStore 按 sid 锁定并撤销该关系全部活动会话及 RT，事务内写入补偿和关系审计，提交后发布。MemberController、AdminSecurity、AdminAuditRoute、SensitiveOperations、OpenAPI 与管理站改用 memberships 路径、关系 ID 和 expected_version，保留专用管理员保护、限流与告警。Members.vue 对齐 IAM-10 标题、全文、取消焦点及红色确认按钮。
- **核对**　独立 V14 和最新 schema 拒绝缺关系与错归属。启停保留 ID，改称呼和同状态不加版本，恢复需新会话。实测并发刷新与移除后无有效家族，其他企业不受影响。旧页更新及删除均 409，新关系不变。正常及已禁用员工取消或关闭不提交，重复点击仅一次，历史只读。无契约偏差。产品管理员授权及联撤依赖 M2-S01，暂不发布。
- **测试**　mvn -f server/pom.xml test 203 项通过，增加失效操作者用例后最终 `mvn -f server/pom.xml -Pintegration -Dit.test=MemberServiceIT,AdminApiIT,SensitiveOperationsIT,InvitationIT,RefreshTokenIT,SecurityAuditIT,CoreMigrationIT,MembershipMigrationIT verify` 203+163 项通过。沿用 S02 离线环境执行 44 项契约和 OpenAPI 校验通过。web 下 npm run typecheck、npm run build 通过。首次 node apps/admin/tests/pages.cjs 缺 Playwright，按 web/README.md 设置 NODE_PATH 使用本机现有依赖后通过。额外用 -Pintegration -Dtest=ArchitectureTest -Dit.test=PortalBrowserE2E#adminMembers,AccountServiceIT verify 通过 5+15 项，更新确认文案后以 PortalBrowserE2E#adminMembers+cleanupReleasesGatewayPort 复测 5+2 项通过。均零跳过。git diff --check 通过，38 个临时端口、网关及清理容器均已释放。

## 2026-12-27 19:40（北京时间） · IAM–Store RBAC M1-S04 邀请入企与历史

- **实现**　V13、SQL 基线验证偏好和依赖后替换两处复合 FK、唯一性和历史索引。InvitationAcceptance 统一插入 MEMBER 新行，同事务消费邀请、记加入审计。InvitationHandoff、TenantAuthorizationFlow、SAS 保存和兑换复核邀请来源及关系。MemberService 保留原邀请，本人只查当前行，InternalMemberController 按当前优先和最近历史去重，MemberController 按关系稳定分页。InvitationPolicy 已排除未移除关系，无需改动。
- **核对**　独立 schema 在映射缺失时阻止升级，修复后偏好仍指旧行，禁用仍占位。HTTP 重入两条不同 ID，旧记录保留邀请、新记录版本 1，旧码、旧接续、旧会话不可用。屏障并发、失败回滚、无目标、多目标及旧偏好回退均通过。无契约偏差，旧管理写入口留待 S05 替换，不独立发布。
- **测试**　mvn -f server/pom.xml test 203 项通过。首轮集成测试因用例连续发短信触发 429，改用已有登录身份确认第二次邀请。最终 `mvn -f server/pom.xml -Pintegration -Dit.test=CoreMigrationIT,MembershipMigrationIT,InvitationIT,InvitationPolicyIT,CurrentIdentityIT,InternalMembersIT,WebSasIT verify` 203+111 项零跳过通过，git diff --check 通过。隔离服务与容器已退出，28 个临时端口无本次监听，56745 后由 Antigravity 使用，未干预。

## 2026-12-27 19:35（北京时间） · IAM-10 移除员工二次确认需求

- **文档**　技术设计、M1-S05 和 I05 补充移除员工专用提示、默认取消及明确确认后才提交的要求。正常和紧急移除均不等待产品交接回执，接口不变。
- **验证**　核对提示原文、文档链接及表格通过。本次只更新文档，页面改动与浏览器测试留在 M1-S05。

## 2026-12-27 19:32（北京时间） · IAM–Store RBAC M1-S03 五态缓存与回源

- **实现**　AuthStateKey、状态服务、授权和管理端各调用点统一使用账号、租户、关系三段成员键，快照与 guard 前态按三列核实，复用 GuardOperations 和 OutboxOperations 的归属校验与重试。AuthStateController、AuthStateLookup 按 C03 校验五字段和两次归属，普通成员与会话快照带 membershipId。Lua 比对关系值。同步 OpenAPI、Redis ACL、两种产品只读测试及夹具。
- **核对**　检查 `rg -n 'iam:membership:' server/src/main/java` 全部构造点。双向 TLS 回源、12 字符合法字段、13 字符未知字段、重复与漏键、跨任期、保护、乱序、损坏和补偿均通过。邀请恢复仅暂按原行 ID 保护，留待 S04 删除。无契约偏差。
- **测试**　首次 `mvn -f server/pom.xml test` 暴露候选行构造括号错误，修正后 clean test 203 项通过。首轮集成 2 项失败，补齐业务令牌夹具并将随机密文的三字符匹配改为完整格式和解码后明文检查。最终 `mvn -f server/pom.xml -Pintegration -Dit.test=AuthStateIT,AuthStateLookupIT,GuardOperationsIT,OutboxOperationsIT,SessionStateIT,AdminBffIT verify` 203+94 项零跳过通过。按 S02 离线环境跑 43 项契约及 OpenAPI 校验通过。sh deploy/tests/up_test.sh、sh deploy/tests/acl_test.sh（沙箱禁止绑定 Unix 套接字，放行后重跑）、git diff --check 通过，26 个临时端口无监听。

## 2026-12-27 19:25（北京时间） · IAM–Store RBAC M1-S02 业务签发与会话绑定

- **实现**　TenantAuthorizationFlow 在候选中保留关系和版本，按原关系识别偏好。SAS 保存授权码、兑换和微信登录在锁内重验。RefreshTokenStore 原子写会话和偏好，切企比较来源和目标，刷新比对原归属。SessionAuthority 与 AdminAccess 按关系、账号、企业联接。业务 AT 及 Web、微信、切企响应对齐 C02，管理响应与 ID Token 保持原形状。同步 OpenAPI、提供方样例和测试夹具。
- **核对**　同版本换关系、同关系换版本均不能兑换旧码，错误关系的 AT 不通过会话校验。核对双端响应与会话、切企目标、原 sid 的截止和独立轮换、跨产品失败后的偏好及管理分支。无契约偏差。五态键沿用旧格式至 S03，本增量不单独发布。
- **测试**　`mvn -f server/pom.xml test` 203 项通过，`mvn -f server/pom.xml -Pintegration -Dit.test=AccessTokenIT,RefreshTokenIT,WebSasIT,WechatLoginIT,SwitchTenantIT,LogoutIT verify` 148 项集成通过。补充错关系验证及偏好夹具后追加 WebLoginIT、MembershipMigrationIT 复测共 203+182 项通过，均零跳过。默认 Python 缺依赖，以 `uv run --offline --python 3.11 --with pyyaml --with jsonschema --with openapi-spec-validator python3 -B -m` 分别执行 `unittest discover -s docs/tests`（43 项）、`openapi_spec_validator docs/openapi-v1.yaml` 通过。git diff --check 通过，日志中 28 个临时端口已释放。

## 2026-12-27 19:19（北京时间） · IAM–Store RBAC M1-S01 关系扩表与升级预检

- **实现**　V12、SQL 基线及后端说明补齐三列候选键、可空关系与审计列、索引和升级预检。保留旧唯一性及两处外键。偏好绑定原行，旧租户会话及 RT 全家族撤销。复用 Outbox 领取及确认，原子删除旧缓存与读标记。刷新在取锁前拒绝旧 RT，归档保留已知关系，MembershipAudit 随业务事务提交或回滚。
- **核对**　PostgreSQL 16.16 隔离夹具 membership-v11.sql 经 pg_dump 和 pg_restore 还原，前后均为 11 版迁移、4 账号、3 关系、4 会话、5 RT、2 偏好、2 邀请。升级后 3 个租户会话、4 个所属 RT 已撤销，原撤销证据、平台会话、SSO、密码、微信及邀请未改。空库、三项异常预检、重复执行、缓存失败重试、迟到回填和归档通过。原约束名与 V1 相符。未连接部署库，真实备份与切换窗口另验。
- **测试**　沙箱禁止短信模拟服务绑定端口，放行后 `mvn -f server/pom.xml test` 203 项通过。首次恢复演练重复创建 public，改为整库备份后 `mvn -f server/pom.xml -Pintegration -Dtest=ArchitectureTest -Dit.test=MembershipMigrationIT,SecurityAuditIT verify` 5+6 项通过。最终 `mvn -f server/pom.xml -Pintegration -Dit.test=MembershipMigrationIT,InvitationMigrationIT,SessionStateIT verify` 203+14 项通过，均零跳过。git diff --check 通过，测试容器退出，日志中 16 个临时端口无监听。无契约偏差，不单独上线。

## 2026-12-27 18:54（北京时间） · 一次入企关系与产品管理员 M0 设计评审

- **内容与变更**　新增[设计包](docs/iam-store-rbac/README.md)六份文档，明确 membership_id、临时禁用、重新入企、刷新会话与五态缓存、产品管理员名单、实时核验、邀请和审计。按现有 V11 工作树设计升级预检与 V12–V15 顺序，拆分 M1/M2 共 12 项。
- **完成范围**　仅设计。已按[独立评审](../integration/docs/iam-store-rbac/07-design-review.md)修订旧会话退出、回源解析及迁移测试分层。未改 Java、Web、部署、现行 OpenAPI 或迁移，未进入 M1。
- **测试状态**　现行 docs/tests 42 项、跨仓样例 8 项及 OpenAPI 校验通过，M0 文档和依赖静态核查通过。目标功能、升级及环境联调未执行。Store 按用户要求保留说明勘误前的指纹，联验前需同步。

## 2026-12-27 · 企业邀请预览时核对当前账号

- **完成时间**　2026-12-27 12:57（北京时间）
- **开发内容与变更**　邀请预览接口按完整手机号比对当前身份，仅不匹配时返回当前脱敏号码。同步 OpenAPI、业务流程及测试。Portal 和服务端需配套更新。
- **实现结果**　匹配时直接确认，不匹配时展示两个脱敏号码，以「退出当前账号，以受邀手机号验证加入」替代确认。无手机号单独提示，成员停用提示联系管理员。退出后保留邀请并进入短信验证，提交时仍由服务端复核。
- **测试结果**　25 项邀请集成、14 项模拟短信单测、42 项契约测试、Portal 类型检查、构建、Chrome 模拟页面测试及 git diff --check 通过。覆盖脱敏后相同的不同号码。未发送真实短信，测试容器已退出，应用和数据库临时端口已释放，未重启现有服务。

## 2026-12-27 · 新建邀请默认全选产品

- **完成时间**　2026-12-27 12:11（北京时间）
- **开发内容与变更**　管理站每次新建邀请默认勾选当前企业全部可选产品。支持逐项取消，全部取消仅入企。订阅失效刷新列表时保留仍有效的选择，重新生成链接沿用原邀请产品。
- **测试结果**　管理站类型检查、构建、2 项单测和 Chrome 模拟页面测试通过，覆盖默认全选、逐项取消、重新打开、提交产品列表和重新生成。未改后端，未启动服务。

## 2026-12-27 · 多产品邀请与定向进入

- **完成时间**　2026-12-27 11:07（北京时间）
- **开发内容与变更**　按本次决定补充 Q6、Q7 及需求 V1.8。管理站支持多选、查看与按原列表重发，创建接口兼容旧单选参数。V11 将旧目标迁至 iam_invitation_product。同步 SQL 基线、OpenAPI、流程、产品接入和部署说明。旧实例不兼容迁移后的表结构，升级须同步发布服务、管理站和 Portal。
- **实现结果**　创建、重发整批校验订阅。预览展示各产品名称、编码和入口状态。本人确认后仅入企一次，主动点击独立的 5 分钟一次性入口，在新标签页进入对应产品和受邀企业。某项不可用不影响其他项，禁止回退其他企业。各所选产品凭自身证书独立查询本次邀请，首次识别成员时幂等落实基础资格，后续增权、撤权和角色由各产品管理。无目标仍仅入企。
- **测试结果**　首轮新测试因两个模拟客户端密钥重复失败，改用独立密钥后通过。最终 203 项常规、176 项定向集成及浏览器测试（含 1 项 Chrome 端到端）、42 项契约、9 项前端单测、两站类型检查、构建、模拟页面、OpenAPI 与 git diff --check 均通过。覆盖旧数据迁移、跨产品拒绝、重复使用、跨企业偏好、部分入口异常及撤权后不重授。浏览器使用模拟短信和产品，实际完成 IAM 授权码兑换。未与真实产品联调，未迁移现有数据库。测试容器均已退出，核对 44 个临时端口无监听，原有服务未动。

## 2026-12-27 · 本地短信签名编码与 503 排查

- **完成时间**　2026-12-27 09:13（北京时间）
- **开发内容与变更**　local 通过专用配置加载器按 UTF-8 读取根目录 .env，保留 Properties 转义规则，修复中文短信签名乱码。补充短信失败阶段及阿里云拒绝、超时等固定分类，不输出上游原文。同步后端说明。
- **测试结果**　中文签名回归修前失败，修后通过。只读核对 local 实际加载的短信字段与 UTF-8 文件一致。36 项单测和 51 项集成测试通过，覆盖邀请发码和失败日志脱敏。未重启现有进程或发送真实短信，原请求的上游错误码无法从旧日志确认。

## 2026-12-26 · 修复邀请短信发送时的网关冲突

- **完成时间**　2026-12-26 16:48（北京时间）
- **开发内容与变更**　按 Q10 统一模拟和阿里云网关的注册条件，修复 local、test 开启阿里云后同时注册两个网关导致发码返回 500 的问题。真实通道配置不全时不回退模拟。依赖模拟收件箱的测试改用 dev，同步后端说明。
- **测试结果**　修前在 local、test 复现 NoUniqueBeanDefinitionException。修后 35 项单测、86 项集成测试通过，覆盖邀请发码与确认、登录、设密和重置。阿里云出站使用替身，未发送真实短信，未重启现有后端。

## 2026-12-25 · 智能填报邀请入口与平台密码重置复审

- **完成时间**　2026-12-25 17:01（北京时间）
- **开发内容与变更**　按 INV-05 对齐智能填报前端实际入口，登记样例改用站点根路径，离线检查按构建路径核对邀请地址，保留同源和回调冲突检查。平台重置密码时读取目标账号类型用于判断权限，连接故障或超时按既有授权读取规则返回 503，写入和提交阶段的错误分类不变。
- **测试结果**　两项重置回归修前均返回 500，修后通过，核对密码、版本、保护记录和失败审计。用相邻智能填报的接续函数及模拟 BFF 复现旧样例跳转失败，修后根路径和子路径均可接续。OpenAPI 校验、41 项 IAM 契约和配置测试、8 项跨仓样例测试通过。未使用真实部署凭证，环境联验仍见 Q12。

## 2026-12-25 · 智能填报工单 20 有效成员核验

- **完成时间**　2026-12-25 16:29（北京时间）
- **开发内容**　按 [Q11 确认结论](docs/open-questions.md)新增 [POST members/active-batch](docs/openapi-v1.yaml#L3476)，复用内网 mTLS、直连来源及产品登记，按服务和操作独立限流、审计。同步需求 §7.6、跨语言规范、[联调配置与样例](docs/store-copilot-integration.md#工单-20-有效成员核验)及验收矩阵，无新增配置或数据库迁移。
- **实现结果**　同一数据库快照校验租户、产品、订阅和 1–200 个互异账号，仅返回有效个人成员 ID 和显示名，禁止缓存。相关授权状态受保护时整批 503。历史回填和邀请依据保持原语义。智能填报过渡期仍分页精确匹配，消费方接入新接口及真实环境联验待完成，未引入 Q13 入企批次。
- **测试结果**　197 项常规测试、27 项成员和回源集成测试、37 项 IAM 契约及配置测试、OpenAPI 校验、Nginx 公网隔离和 git diff --check 均通过。覆盖全局停用但关系有效、成员停用及移除、跨租户、专用管理员、状态保护、批量边界、证书与限流。消费方原有子集通过 4 项跨仓检查、38 项契约测试和 8 项文件指纹核对，尚未包含新增接口。临时容器已退出，网关自检及两轮服务、数据库端口释放核对通过，原有服务保留。

## 2026-12-25 · 智能填报 V1 联调与邀请专项阶段 8 入口切换

- **完成时间**　2026-12-25 15:41（北京时间）
- **开发内容**　对照 integration《IAM 与智能填报跨项目契约差异清单》01、09、11、16、20～26，核对两仓调用点和 IAM 现有实现。按 23 下线直接添加、恢复已移除员工的旧 POST、员工初始密码和平台对个人账号的重置。管理端常规构建统一使用邀请，保留建租专用管理员初始化、核验重置和强制改密。同步 OpenAPI、业务流程和部署说明，无新增数据库迁移。
- **接入支持**　补充[提供方契约及联调配置](docs/store-copilot-integration.md)、分环境登记检查、公共与内网 Spring 模板、按登记产品生成的 Redis 只读 ACL 及 V1 脱敏样例。移除静态服务密钥示例。保留历史 batch 与本次入企邀请依据的不同语义。精确核验、时延验收、离企协作、消息代发见 [Q11～Q14](docs/open-questions.md)。
- **测试结果**　首轮 197 项常规测试通过，684 项集成测试中 1 项新增用例因测试手机号重复报错。更换独立数据后，回源、目录、邀请、管理 BFF 和浏览器定向复跑共 100 项全通过，含 25 项 Chrome 端到端。两轮按最终报告去重为 197 项常规、686 项集成、25 项浏览器，均通过。覆盖旧 POST 直连和 BFF 均 405、邀请前后可见性、移除重邀、专用管理员保护、双方式登录、逐键缺失时的 mTLS 回源及全局禁用账号的历史展示。双站构建、类型检查、9 项前端单测、模拟页面、OpenAPI 校验、35 项 IAM 契约及配置测试、部署脚本、Redis 隔离、Nginx 和 git diff --check 通过。测试容器退出，核对 115 个临时端口无监听，原有容器未动。
- **联签状态**　智能填报工作区已切换至 V1 子集，14 个操作及引用组件比对一致，消费侧 38 项契约测试通过。原 integration/check_contracts.py 仍以旧请求为来源，退出 2。复用校验器替换成 V1 请求后双仓 11 个正例均过，4 个旧请求均被拒绝。消费仓 SHA256SUMS 中 5 项尚未匹配，未代改冻结件。未使用真实部署登记、微信或短信，产品接续使用测试替身，跨服务证书、共享 Redis、双端及性能联验和正式联签待完成。

## 2026-12-25 · 专项阶段七复审 · 短信调用超时与单次投递

- **完成时间**　2026-12-25 15:08（北京时间）
- **开发内容与变更**　新增 AliyunSmsClient，保留阿里云 SDK 的参数映射、签名工具和响应模型，使用独立的 OkHttp 客户端落实 5 秒调用超时，禁止重定向和自动重发。同步更新依赖、网关装配、回归测试与后端说明。未改变业务接口、验证码状态或限额规则。
- **测试结果**　本机模拟上游复现了分段响应超过 5 秒仍受理、503 携带 `Retry-After: 0` 时二次发送的问题。修复后三项定向测试通过，验证签名和前导零、拒绝迟到成功响应、上游要求立即重试时仅发送一次。未发送真实短信，7.4 的真机结果对应修复前版本。

## 2026-12-25 · 专项 7.4 · 真实短信收码与验码通过

- **完成时间**　2026-12-25 14:59（北京时间）
- **开发内容与变更**　新增 AliyunSmsLiveCheck 和 server/README.md 人工联调说明，更新 [Q10](docs/open-questions.md)。仅显式启用并在本机确认后执行。真实阿里云服务与临时 IAM、PostgreSQL、Redis 联调，四次发送间隔均超过 60 秒。没有向其他号码发送或在生产环境启用短信。未改动冻结契约、数据库迁移或阶段 8 的切换安排。
- **真实短信验收**　本人授权的一个号码，四次 SendSms 均获受理，四次实际收码和验码均通过。邀请核验及确认后建立无密码个人账号和普通成员关系。首次设密后密码可登录。短信登录会话记录 SMS_CODE。短信找回后旧密码被拒绝，新密码登录成功。仅验证本次接收号码，未覆盖其他运营商。
- **自动化与清理**　27 项网关及环境隔离测试复测通过，生产环境和混合生产配置无法启用模拟短信。与 7.3 的模拟结果分开统计。检查联调日志与测试报告，未发现完整接收号码、出站参数或访问密钥。验证进程、临时容器均已退出，确认监听端口释放，git diff --check 通过。

## 2026-12-25 · 专项 7.3 · 阿里云短信网关与业务联调

- **完成时间**　2026-12-25 14:54（北京时间）
- **开发内容与变更**　server 引入官方 SDK，新增 AliyunSmsConfiguration 和 AliyunSmsGateway，通过外置变量启用中国站 HTTPS 单号投递。签名已补入被忽略的本地 .env，配置示例与后端说明同步。仅确认受理时激活验证码，故障保留限额、隐藏上游原文、不自动重试，密码入口仍可用。原 API、Redis、数据库和冻结契约不变。
- **测试结果**　AliyunSmsGatewayTest 以本机 HTTP 模拟上游验证 SDK 签名、前导零、超时及环境隔离，AliyunSmsIT 替换出站客户端验证四种用途和五种故障。194 项常规、69 项集成、30 项契约及差异检查通过。核实临时监听和容器退出。本项未发送真实短信。

## 2026-12-25 · 专项 7.2 · 验码职责与发送规则

- **完成时间**　2026-12-25 14:49（北京时间）
- **开发内容与变更**　server/README.md 记录 SendSms 的单号发送、超时不自动重试、用量和计费规则。保留 IAM 生成、Redis 摘要核验及现有限额，明确上游自然窗口、跨发送方限制和本地窗口的区别。
- **测试结果**　核对六位码替换后含签名共 33 字。19 项单测、16 项隔离集成测试、git diff --check 通过。测试容器退出，临时端口已释放。未产生短信调用。

## 2026-12-25 · 专项 7.1 · 公司短信接口确认

- **完成时间**　2026-12-25 14:48（北京时间）
- **开发内容与变更**　[Q10](docs/open-questions.md) 已确认。IAM 直连阿里云 SendSms，共用已审核的验证码模板。移动报备成功，联通、电信已报备待验证。明确模拟测试与本人授权收码的边界。
- **测试结果**　核对官方接口、签名截图和本地配置项。模板查询返回 403，由用户确认模板编号及审核状态。30 项契约、19 项短信单测及 git diff --check 通过。尚未验证发送权限或送达。

## 2026-12-25 · 专项阶段六复审 · 定向邀请与过渡期密码恢复

- **完成时间**　2026-12-25 14:28（北京时间）
- **开发内容与变更**　邀请选项、记录和确认弹窗同时显示产品名称与唯一编码，便于核对同名产品。成员管理和全局账号页共用构建开关。常规生产构建在真实短信接入前保留平台核验后重置个人账号密码的入口。开发和邀请验收构建仍由员工短信自助找回，租户专用账号的核验重置不变。
- **测试结果**　修复前用 Chrome 复现同名选项无法区分、常规构建缺少个人重置入口。修复后两种管理站构建及模拟页面测试通过，核对选中编码对应的产品 ID、生成结果、列表、重发与撤销弹窗，以及不同构建和账号类型的重置入口。恢复常规构建的浏览器重置流程，增加一次性新密码只读且非空的检查。

## 2026-12-25 · 专项 6.7 · 前端联调验收通过

- **完成时间**　2026-12-25 14:21（北京时间）
- **开发内容与变更**　完成管理员创建及复制、身份不匹配拒绝、员工模拟短信确认、定向进入产品、首次设密、密码和短信分别登录、短信找回与失效链接检查。以临时 HTTPS 站点和测试 BFF 模拟产品，真实 IAM 执行授权及兑换。断言确认前未建号、首次设密前无密码、受邀租户、普通成员关系及凭证版本。Q8、Q9 已处理。正式切换、旧接口下线和公司短信不在本阶段执行。
- **测试结果**　首测修正模拟产品回调接收方式。全组回归发现运维测试在多条补偿记录中定位不唯一，改为按本用例状态键定位。复测 25 项 Chrome 端到端、23 项邀请、5 项短信登录与故障集成全部通过。加上 6.3 和 6.5，合计 116 项后端及浏览器用例。双站类型检查、三种构建、9 项前端单测、两站模拟页面、30 项契约及 git diff --check 通过。确认测试容器退出，核对 37 个临时端口均无监听。真实产品仍待联调。

## 2026-12-25 · 专项 6.6 · 成员管理与管理凭证

- **完成时间**　2026-12-25 14:15（北京时间）
- **开发内容与变更**　支持编辑和清除企业内称呼、禁用、恢复与移除，保护唯一管理员。开发及专项构建以邀请替代直接添加，个人账号不再显示平台重置密码操作，保留专用账号初始化。按阶段 8 切换顺序将旧添加及凭证隔离在常规生产构建，新增 build:invitation 独立验收构建。
- **测试结果**　双站及专项构建、2 项管理单测、模拟 Chrome、5 项真实浏览器测试通过。进一步隔离旧组件后复跑 3 项真实浏览器测试通过，专项产物无旧添加和员工初始密码提示。核对称呼、生命周期、管理员强制改密、建租凭证及端口释放。

## 2026-12-25 · 专项 6.5 · 邀请管理与有效产品读取

- **完成时间**　2026-12-25 14:13（北京时间）
- **开发内容与变更**　增加企业成员和邀请记录页签。记录页支持筛选、生成、一次展示、手动复制链接或文案、撤销及重新生成。按 Q9 增加无参数的 GET /bff/admin/invitation-products，仅当前租户专用管理员可读，复用原有产品查询。
- **测试结果**　管理站构建、2 项单测、Chrome 模拟页面和 26 项 AdminBffIT 通过。核对请求体、两种复制、重发与撤销的记录 ID、平台拒绝及失效订阅排除。测试日志中的端口已释放。

## 2026-12-25 · 专项 6.4 · 邀请确认与产品接续

- **完成时间**　2026-12-25 14:11（北京时间）
- **开发内容与变更**　新增 /invite，路由初始化前清除邀请片段，仅展示契约摘要。匿名验码、本人免码及显式退出切换均须确认。加入后按 JOINED、OPEN_PRODUCT 或 UNAVAILABLE 分流，仅允许合规 HTTPS 入口携带一次性片段，不回退其他企业。
- **测试结果**　Portal 构建、7 项单测及 Chrome 模拟页面通过。覆盖只预览、同页再次打开、匿名加入、账号不匹配、退出切换、失效链接、无目标、订阅及入口异常和接续片段。

## 2026-12-25 · 专项 6.3 · 本人账号安全

- **完成时间**　2026-12-25 14:10（北京时间）
- **开发内容与变更**　按 Q8 仅在个人 SELF_PASSWORD 上下文返回布尔 password_set。前端严格校验状态，未设密时由服务端从本人会话取号，已设密走旧密码修改。两者成功后提示全设备重登，保留管理强制改密。
- **测试结果**　Portal 构建、7 项单测、Chrome 模拟页面及 37 项后端集成通过，覆盖独立 SSO、字段隔离、本人设密、旧密码修改、重置及撤销。已核对测试日志中的应用及数据库端口。

## 2026-12-25 · 专项 6.2 · 业务短信找回

- **完成时间**　2026-12-25 14:08（北京时间）
- **开发内容与变更**　仅业务密码登录提供忘记密码。复用登录预会话、个人密码校验与短信控件，使用 RESET_PASSWORD 发码并提交重置，成功提示回原应用重登。
- **测试结果**　Chrome 首测发现可选布尔属性默认关闭导致找回发码无效，显式设默认值后复测通过。核对请求字段、确认密码不一致、成功提示和管理入口隔离。Portal 构建、6 项单测及差异检查通过。

## 2026-12-25 · 专项 6.1 · 统一登录门户

- **完成时间**　2026-12-25 14:07（北京时间）
- **开发内容与变更**　记录 Q8、Q9 已确认结论。业务 Web 默认短信，支持切换密码、60 秒重发倒计时和服务故障提示。沿用服务端入口、CSRF 轮换及授权续接，管理入口只提供专用用户名和密码。
- **测试结果**　Portal 构建、6 项单测和 Chrome 模拟接口页面测试通过，核对两种请求体、前导零、故障切换、授权续接及管理入口。真实后端联调留到 6.7。

## 2026-12-25 · 专项阶段五复审 · 邀请告警关联审计

- **完成时间**　2026-12-25 13:55（北京时间）
- **开发内容与变更**　修复邀请与微信绑定等固定格式告警的请求 ID 被误判为手机号的问题。LogSanitizer 保留服务端 UUID，继续脱敏异常链和普通日志。增加固定请求 ID 的回归测试。
- **测试结果**　前一轮邀请集成 23 项通过，包含移除时旧邀请恰好过期的情况。全量回归中微信绑定告警断言失败，使用相同请求 ID 在邀请告警中复现。修正后 5 项日志检查通过，微信与邀请告警均能对应原请求 ID。

## 2026-12-25 · 专项阶段五复审 · 移除重邀与产品接续

- **完成时间**　2026-12-25 13:49（北京时间）
- **开发内容与变更**　移除成员时在同一事务内终结本租户同手机号的待接受邀请，兼容旧添加入口。创建和重发按整秒计算七天期限。邀请预会话的固定截止时间传递到建会话时复核。产品入口排除不符合响应契约的地址和等价回调，授权查询参数解析失败时拒绝请求，避免误选其他企业。
- **测试结果**　修复前新增回归用例出现 8 次预期失败。修复后定向验证通过 4 项常规测试和 22 项邀请集成测试。另补移除时邀请恰好过期的用例，随全量验证执行。产品预分配仍待实际联调。

## 2026-12-25 · 专项 阶段五 IAM 后端验收通过 · 企业邀请体系

- **完成时间**　2026-12-25 13:33（北京时间）
- **开发内容与变更**　按 Q6、Q7 和专项计划依次完成九项。补充管理员创建、短信入企、移除、重邀并复用本人会话的 HTTP 链路，验码失败分别记录短信与入企拒绝。测试库模拟产品事务，验证授权失败回滚、重试生效及主动撤权后重复读取不会重授。更新需求状态、专项计划验收范围、契约引用与网关测试。未修改 plan.md 或向现有运行环境部署。
- **测试结果**　总回归 179 项常规、193 项定向集成通过。补充审计和产品模拟后复测 179 项常规、27 项集成通过。30 项契约、7 个邀请操作核对、V10 与 SQL 基线对照、Nginx 语法、双域 HTTPS 网关和 git diff --check 通过。确认 Testcontainers 退出、日志所列 82 个应用及数据库端口和临时网关端口已释放。真实业务产品、前端和公司短信尚未联调，旧添加成员入口按阶段 8 安排保留。

## 2026-12-25 · 专项 5.9 · 通讯录与基础授权依据

- **完成时间**　2026-12-25 13:29（北京时间）
- **开发内容与变更**　InternalMemberController 和 InternalMemberSecurity 提供产品证书限定的本次入企邀请 ID 读取。复用成员接口快照、订阅、来源白名单、限流及审计。其他有效成员沿用通讯录授权。
- **测试结果**　9 项常规、23 项集成通过。InternalMembersIT 以真实 mTLS 验证未持证、成员停用、无目标、订阅失效与重复读取。产品处理失败、重试及去重为模拟验证。git diff --check 通过。

## 2026-12-25 · 专项 5.8 · 受邀企业接续

- **完成时间**　2026-12-25 13:28（北京时间）
- **开发内容与变更**　InvitationPortalController 增加确认、限流与审计。InvitationHandoff 校验入口和订阅，PortalSession 复用身份或建立 INVITATION 会话，SAS 对一次性上下文指定的企业签码并在兑换时复核。Nginx 开放邀请 API，补充服务配置示例。
- **测试结果**　5 项架构、45 项集成通过。修正测试中未设置最近租户的前置数据，验证 PKCE 兑换、失效和跨会话拒绝、无目标、订阅或入口失效时保留成员、不回退。git diff --check 通过。真实产品 BFF 未联调。

## 2026-12-25 · 专项 5.7 · 禁用与重加

- **完成时间**　2026-12-25 13:25（北京时间）
- **开发内容与变更**　MemberService 移除时清空本次入企关联。InvitationAcceptance 对 REMOVED 走现有保护态及 Outbox，恢复原行、清除移除时间、重置 MEMBER 并递增版本。
- **测试结果**　5 项架构、20 项集成通过，涵盖禁用、旧 AT 拒绝、Redis 版本和其他企业不变。增加锁等待后期限检查，复测 2 项集成通过。git diff --check 通过。

## 2026-12-25 · 专项 5.6 · 原子入企

- **完成时间**　2026-12-25 13:23（北京时间）
- **开发内容与变更**　InvitationAcceptance 在同一事务内锁定账号、租户和邀请，建立普通成员、关联本次邀请、按期限条件接受。增量迁移 V10 添加可空唯一关联，历史记录不变。
- **测试结果**　5 项架构、9 项集成通过，含空库、V9 升级、并发仅一次成功、注入最终更新失败后三项业务写入全部回滚。git diff --check 通过。

## 2026-12-25 · 专项 5.5 · 已核验身份与账号

- **完成时间**　2026-12-25 13:22（北京时间）
- **开发内容与变更**　InvitationAcceptance 仅接收已核验身份，在入企事务中复用 AccountService.personalForMembership，检查保护态、版本及本人 SSO。
- **测试结果**　5 项架构与 5 项集成测试通过，核对无密码创建及回滚、并发复用、旧账号和微信绑定快照一致、退出后拒绝。git diff --check 通过。

## 2026-12-25 · 专项 5.4 · 预览与身份核验

- **完成时间**　2026-12-25 13:21（北京时间）
- **开发内容与变更**　InvitationFlow、InvitationPortalController、PortalContextController、WebLoginSecurity 与 SmsController 支持独立预会话、预览、受邀号码发码、登录身份匹配及一次性验码。
- **测试结果**　InvitationIT 与短信登录回归共 6 项集成、11 项常规通过。验证预览无写入、撤销拒绝、跨邀请及重放拒绝、不匹配不能绕过。git diff --check 通过。

## 2026-12-25 · 专项 5.3 · 并发约束与审计

- **完成时间**　2026-12-25 13:20（北京时间）
- **开发内容与变更**　InvitationService 持锁过期旧记录，依靠 V9 部分唯一索引裁决并发请求。管理路由和 SensitiveOperations 对写操作按管理员每分钟 30 次限流，补充成功及失败审计、告警与日志脱敏。
- **测试结果**　5 项架构、3 项定向集成通过，含并发 200/409、过期再发、429、脱敏审计及数据一致性。git diff --check 通过。

## 2026-12-25 · 专项 5.2 · 邀请管理

- **完成时间**　2026-12-25 13:19（北京时间）
- **开发内容与变更**　InvitationController、InvitationService、AdminSecurity 和 AdminJson 实现创建、分页查询、撤销和事务内重新生成。凭证只以 HTTPS 片段返回，数据库保存摘要，管理查询脱敏。
- **测试结果**　AdminApiIT 邀请全生命周期与 5 项架构测试通过，校验 7 天有效、no-store、越权拒绝、重发失效和无提前建号。git diff --check 通过。

## 2026-12-25 · 专项 5.1 · 邀请发起校验

- **完成时间**　2026-12-25 13:17（北京时间）
- **开发内容与变更**　InvitationPolicy 复用 MemberService 事务内专用管理员校验和称呼规则，标准化手机号、排除现有成员、锁定并复核产品及订阅期限。
- **测试结果**　8 项常规与 5 项集成测试通过。首次测试依赖不存在的预置产品，已改用隔离测试数据。未新增账号、成员和邀请，git diff --check 通过。

## 2026-12-25 · 专项 阶段五 Q6、Q7 契约确认

- **完成时间**　2026-12-25 13:16（北京时间）
- **开发内容与变更**　需求 V1.7、专项计划、OpenAPI、DDL、流程、接入规范、契约评审和问题记录同步。目标产品邀请自动取得基础资格，产品幂等落实。按产品配置默认 Web 入口，复用身份和一次性上下文，授权码兑换后更新偏好，不跨企业回退。
- **测试结果**　30 项契约测试通过，核对响应分支、产品读取及状态隔离。尚未实施业务代码。

## 2026-12-25 · 专项阶段四复审 · 短信找回须更换密码

- **完成时间**　2026-12-25 11:55（北京时间）
- **开发内容与变更**　按 LOGIN-04 修正个人账号短信找回。AccountAccessService 在写入前拒绝与当前密码相同的新密码，返回 400 INVALID_REQUEST，保留账号版本和已有会话。普通自助改密和管理账号流程保持原有行为。
- **测试结果**　新增 SmsPasswordIT 回归，修复前复现返回 204，修复后验证返回 400、原 SSO 和访问令牌仍有效、已核验短信码不可再次使用。隔离验证通过 14 项密码编码测试和 29 项密码相关集成测试。

## 2026-12-25 · 专项 阶段四验收通过 · 双方式登录与密码管理

- **完成时间**　2026-12-25 11:45（北京时间）
- **开发内容与变更**　六项按序验证通过。业务密码和短信登录共用租户选择与 OIDC 授权，管理会话只允许对应专用账号密码认证。个人首次设密、凭旧密修改和短信找回后均撤销已有会话。未修改 plan.md、专项计划、冻结契约及数据库迁移。邀请流程、前端及真实短信分别留在阶段 5、6、7。
- **测试结果**　最终 Maven 验证通过 179 项常规和 271 项定向集成测试，无失败、错误或跳过。29 项契约测试、六条 POST 路由核对和 git diff --check 通过。已确认本次测试应用、PostgreSQL、Redis 和 Testcontainers 清理容器退出，临时端口释放。

## 2026-12-25 · 专项 4.6 · 双方式登录与授权回归

- **完成时间**　2026-12-25 11:42（北京时间）
- **开发内容与变更**　WebSasIT 复用密码和短信登录参数化场景，核验 OIDC 回跳、PKCE 兑换、最近租户、回退提示、切换失败保留原上下文、独立会话、刷新与全局退出。SmsPasswordIT 补充首次设密后两种方式均可重新登录。
- **测试结果**　16 项常规、86 项集成和 29 项契约测试通过。两种方式均覆盖零、单、多租户，兑换前不写最近租户。git diff --check 通过。

## 2026-12-25 · 专项 4.5 · 密码写入与已有会话失效

- **完成时间**　2026-12-25 11:40（北京时间）
- **开发内容与变更**　沿用 AccountAccessService 的版本、撤销及 Outbox 事务。SmsPasswordIT 对首次设密、凭旧密修改和短信找回复用同一组跨租户断言，并发提交首次设密和找回仅消费一次。
- **测试结果**　22 项常规、82 项集成、git diff --check 通过。三种操作均只增加一次版本，旧 AT、RT 及 Web SSO 失效，原密码不可登录，保留微信绑定和成员关系。

## 2026-12-25 · 专项 4.4 · 个人首次设密和短信找回

- **完成时间**　2026-12-25 11:39（北京时间）
- **开发内容与变更**　SmsController、PasswordController 和 WebLoginSecurity 增加本人 SET_PASSWORD 及业务预会话 RESET_PASSWORD 流程。AccountAccessService 复用旧密码修改事务，按本人会话取号或核验后定位已设密个人账号，锁内复核手机号、版本和原凭证。保留管理重置。更新服务说明。
- **测试结果**　25 项常规、35 项集成和 git diff --check 通过。覆盖跨用途与跨会话、弱密码、CSRF、重复设密 409、旧会话和重复验码 401、管理账号及停用账号拒绝、原密码失效与新密码登录。

## 2026-12-25 · 专项 4.3 · SSO 认证方式与管理入口隔离

- **完成时间**　2026-12-25 11:37（北京时间）
- **开发内容与变更**　PortalSession 创建时在账号锁内复核账号类型，管理账号仅允许 PASSWORD。PortalFlowStore 拒绝短信来源推进管理确认及强制改密。复用既有 SAS 入口、签码和兑换校验，补充 WebSasIT 和说明。
- **测试结果**　11 项常规及 62 项集成测试通过。真实 HTTP 模拟短信登录可继续业务授权，管理入口重新验密，覆盖历史角色、UNKNOWN、INVITATION 和 SMS_CODE、强制改密及错误租户。git diff --check 通过。

## 2026-12-25 · 专项 4.2 · 业务 Web 双方式登录

- **完成时间**　2026-12-25 11:36（北京时间）
- **开发内容与变更**　新增 LOGIN 发码及短信登录，绑定同一业务预会话、手机号、用途和 CSRF。通过核验后才查账号，未建号返回 403 ACCESS_DENIED。共用授权和轮换流程，按实际方式写入 SMS_CODE 或 PASSWORD。更新服务说明。
- **测试结果**　30 项常规、51 项集成和 git diff --check 通过。覆盖未建号且邀请未消费、无密码、禁用、无租户、跨流程、重复消费、限流及无网关时同一流程可切密码。

## 2026-12-25 · 专项 4.1 · Web 身份核验与授权拆分

- **完成时间**　2026-12-25 11:34（北京时间）
- **开发内容与变更**　WebLoginService 分离预会话及客户端检查、账号查询、密码核验和授权。仅匿名登录步骤可提交登录，沿用已有租户选择、强制改密、SSO 和预会话轮换。WebLoginController 保持密码接口不变。
- **测试结果**　25 项常规、37 项集成、29 项契约测试通过。核对无密码拒绝、管理入口、限流、审计、授权前不写最近租户和 git diff --check。

## 2026-12-25 · 企业邀请专项阶段三验收通过

- **完成时间**　2026-12-25 11:24（北京时间）
- **开发内容与变更**　完成四种短信核验上下文、SMS_CODE 策略、Redis 一次性核验与发送限额、独立审计、告警、脱敏及开发测试模拟网关。未修改 plan.md、专项计划、冻结契约或数据库迁移。Portal 和邀请 HTTP 流程留在阶段 4、5，真实网关及限额核对留在阶段 7。
- **测试结果**　最终 Maven 验证通过全部 179 项常规测试和 123 项定向集成测试，无失败、错误或跳过。覆盖短信、密码登录、微信登录、Portal 上下文、改密、限流与告警。29 项契约测试和 git diff --check 通过。已确认本次应用及测试容器退出，临时端口释放，保留原有服务。

## 2026-12-25 · 专项 3.4 · 模拟短信与环境隔离

- **完成时间**　2026-12-25 11:22（北京时间）
- **开发内容与变更**　MockSmsGateway 仅在显式启用的 profile 全部属于 local、dev、test 时注册。进程内按号码摘要和用途短暂保存最新消息，仅可读取一次。默认、生产及其他混合环境不加载。无网关时发码和验码均拒绝，密码登录独立可用。同步 server/README.md 的接入说明、配置及边界。
- **测试结果**　24 项常规、21 项集成测试通过。覆盖环境白名单、混合生产配置、失效时间、四种模拟收发与消费、无网关的 503 及实际密码登录。git diff --check 通过。

## 2026-12-25 · 专项 3.3 · 短信发送限额、审计与告警

- **完成时间**　2026-12-25 11:20（北京时间）
- **开发内容与变更**　SmsRateLimiter 复用 LoginSourceIp 和 LoginAlerts，原子检查手机号重发间隔、小时、日、来源 IP 和总量，预占成功才替换前码。沿用独立固定窗口，拒绝不扣额度，网关失败保留预占。模拟期 IP 每小时 60、总量每小时 1000，可配置并待阶段 7 核对。复用 SecurityAudit，补充短信告警及日志脱敏。
- **测试结果**　47 项常规和 28 项集成测试通过。验证多维限额、Retry-After、12 个并发发送仅一次取得最后名额、审计、故障、告警、日志和可信来源。git diff --check 通过。

## 2026-12-25 · 专项 3.2 · 发码、时效与一次性核验

- **完成时间**　2026-12-25 11:18（北京时间）
- **开发内容与变更**　SmsVerificationService 通过 SmsGateway 发码，SmsPhoneVerifyProvider 实现 SMS_CODE。抽取 AuthDigest，保留原登录摘要前缀，短信按上下文和验证码分别计算带密钥摘要。Redis 原子替换、确认、计错及消费，默认六位、300 秒、五次错误。网关故障不激活待发送码。
- **测试结果**　11 项常规和 19 项集成测试通过，含短信 11 项、登录告警 8 项。24 个并发核验只成功一次，跨用途、邀请、流程、号码、超时、重发与故障均按契约拒绝，无新增个人账号、邀请、成员或 SSO。git diff --check 通过。

## 2026-12-25 · 专项 3.1 · 短信验证码用途与流程绑定

- **完成时间**　2026-12-25 11:16（北京时间）
- **开发内容与变更**　新增 SmsPurpose 和 SmsContext，复用 InputNormalizer，按四种用途、标准化手机号和服务端会话摘要区分核验上下文。仅接受邀请时必须绑定内部邀请 UUID。未增加 HTTP 路由或更改数据库。
- **测试结果**　SmsContextTest 6 项、微信核验 15 项、架构 5 项及契约 29 项通过。检查上下文脱敏、用途与邀请隔离、错误输入及 git diff --check。

## 2026-12-24 · 租户唯一管理员契约与验收规则

- **完成时间**　2026-12-24 22:48（北京时间）
- **规则与适用范围**　按 [Q5](docs/open-questions.md) 和[专项开发计划](企业邀请与双方式登录开发计划.md#账号隔离与实施顺序)，每个租户只有一名管理员。建租事务同时创建租户、`TENANT_ADMIN` 专用账号及管理员关系，任一步失败全部回滚。个人账号不得提升为租户管理员。产品内的业务角色由各产品独立管理。
- **计划衔接**　原计划 §1.3、阶段 2.4、2.6、3.3、3.5 及 AC-14 涉及租户管理的内容以本条为准。取消个人兼任、成员角色分配和管理登录多候选流程。原 AC-20 所述个人兼任管理员场景不适用。其余要求沿用原计划，未修改 plan.md。
- **变更内容**　同步需求 §4.2、数据模型、管理接口和验收项，更新 OpenAPI、SQL 基线注释、业务流程、跨语言接入规范及契约复核。成员响应的 `iam_role` 标为只读。新增契约测试，覆盖建租、添加成员、编辑成员、创建邀请和接受邀请时禁止指定管理员身份。未改业务代码、表结构或迁移。
- **测试结果**　29 项契约测试、OpenAPI 3.1 规范校验及 git diff --check 通过。比对确认请求和响应结构、可执行 SQL 均未改变。

## 2026-12-24 · 专项阶段二审查 · 每租户唯一管理员

- **完成时间**　2026-12-24 22:34（北京时间）
- **确认结论**　[Q5 已确认](docs/open-questions.md)。每个租户只有一名管理员，由建租事务创建专用账号。个人账号不能提升为管理员。当前开发环境没有存量租户或担任管理员的个人账号，无需额外迁移。未修改 V9 或 plan.md。
- **变更内容**　核对建租和成员写入路径，保留已删除角色授予入口的实现。成员页标明唯一管理员，隐藏其禁用和移除操作。全局账号页隐藏在用租户专用管理员的禁用操作，保留密码重置。同步需求、专项计划、流程、接入指南和服务说明，区分正常登录与旧预会话确认。
- **测试结果**　前一批审计修复通过 159 项常规、605 项集成、24 项浏览器及清理测试。本次新增建租和成员操作后的唯一管理员断言、单独提交角色字段的拒绝断言及浏览器操作检查。已通过前端 8 项测试、双站类型检查和构建、git diff --check，新增断言随本次全量复验执行。

## 2026-12-24 · 专项阶段二审查 · Portal 拒绝审计

- **完成时间**　2026-12-24 22:25（北京时间）
- **开发内容与变更**　管理预会话读取登录流程或强制改密页面时，身份校验通过后保留服务端已选的租户和账号。后续授权复查拒绝时，READ_PORTAL_CONTEXT 可按操作者和租户追溯。跨来源请求仍匿名记录。未改变登录、授权和迁移规则。
- **测试结果**　新增两项登录后停租回归，修复前均复现审计字段缺失，修复后 PortalContextIT 全部 7 项通过，覆盖跨来源拒绝。存量租户升级前检查见[问题 Q5](docs/open-questions.md)。

## 2026-12-24 · 企业邀请专项阶段二验收通过

- **完成时间**　2026-12-24 22:11（北京时间）
- **开发内容与变更**　[专项计划阶段二](企业邀请与双方式登录开发计划.md)四项已完成。个人账号支持无密码创建和跨企业复用，本人可查密码状态。管理账号与业务账号隔离，租户专用管理员仅进入唯一所属租户。按 Q4 保留既有确认接口兼容，正常登录不产生管理多候选。同步服务说明。未修改 plan.md 或冻结契约。
- **验证结果**　Maven 全量 clean verify 通过，159 项常规测试、603 项集成测试均无失败、错误或跳过。另通过 24 项浏览器及清理测试、28 项契约测试、8 项前端测试、双站类型检查和生产构建。git diff --check 通过。测试容器、应用与临时网关均已退出，已核对端口释放。
- **交付边界**　旧添加成员接口按计划保留初始凭证，后续邀请流程使用新的无密码建号入口。本次未进入阶段三。

## 2026-12-24 · 专项 2.5 · 本人密码状态与无密码验证

- **完成时间**　2026-12-24 22:05（北京时间）
- **开发内容与变更**　CurrentIdentityController 在本人只读快照内查询并返回 password_set，不读取密码哈希。WebLoginService 对无密码账号与未知账号统一校验替代哈希并拒绝，沿用限流及拒绝审计。原有编码器拒绝空哈希，保留既有密码兼容、复杂度和全账号撤销流程。更新服务说明。
- **测试结果**　WebLoginIT 30 项、WechatLoginIT 33 项、PasswordIT 17 项、CurrentIdentityIT 10 项、管理账号查询 1 项和编码器 14 项通过。验证无密码不能创建登录会话、微信登录可见未设密状态、旧密修改不能代替首次设密、既有密码无须重置、管理账号列表与成员查询不返回 password_set。git diff --check 通过。

## 2026-12-24 · 专项 2.4 · 无密码个人建号与跨企业复用

- **完成时间**　2026-12-24 22:03（北京时间）
- **开发内容与变更**　AccountService 增加事务内按标准化手机号创建或复用个人账号的入口。新账号默认无密码、免强制改密，复用时锁定并复核账号状态，不覆盖原资料。MemberService 的旧添加成员接口显式使用过渡建号方法，只有新建成功才返回初始密码。建租初始化保持原样，未接入阶段 5 邀请流程。
- **测试结果**　MemberServiceIT 13 项、TenantServiceIT 20 项、旧成员 API 1 项、迁移 4 项及密码编码 14 项通过。验证并发同号入企仅一个账号、回滚不留孤立账号、禁用账号拒绝复用、第二家企业复用后原密码、版本、两项微信绑定与原成员记录不变。git diff --check 通过。

## 2026-12-24 · 专项 2.3 · 登录与管理会话隔离

- **完成时间**　2026-12-24 22:02（北京时间）
- **决策与变更**　[Q4 已确认](docs/open-questions.md)。租户管理账号只属于一个租户，异常多租户关系拒绝管理授权。保留冻结确认接口兼容旧预会话，正常登录直接选定唯一租户。WebLoginService、TenantAuthorizationFlow、PortalSession 和 SAS 授权流程区分业务手机号、专用管理用户名及账号类型。管理仅复用 PASSWORD 会话，跨入口重新登录。Portal 及改密预会话复核权限，SessionAuthority、AdminAccess 和写事务拒绝旧个人管理身份。管理页面和服务说明同步调整。未改冻结契约。
- **测试结果**　分批验证 324 项集成测试、24 项浏览器及清理测试、5 项架构测试和 8 项前端测试，双站类型检查、构建及 git diff --check 通过。旧跨入口断言由 403 改为重新登录，保留同入口缺角色 403 审计测试。浏览器首轮 Node 16 无法加载 Playwright，改用本机 Node 22 复跑通过。核实异常授权码兑换回滚、旧会话不可刷新、唯一租户免订阅、强制改密与微信业务登录。

## 2026-12-24 · 专项 2.2 · 管理权限、专用管理员保护与业务通讯录

- **完成时间**　2026-12-24 21:49（北京时间）
- **开发内容与变更**　AdminAccess、AccountAccessService、MemberService 按专用账号类型和实时角色校验管理请求与事务权限，最后一名管理员保护仅计有效租户专用管理员。重置密码按账号类型判定强制改密，个人历史角色不触发。InternalMemberController 的检索和批量回填仅返回 PERSONAL，保留停用和移除的个人成员历史。未改写存量角色或业务授权。
- **测试结果**　AdminApiIT 49 项、TenantServiceIT 20 项、MemberServiceIT 10 项、InternalMembersIT 11 项通过。AccountServiceIT 首轮两处测试数据错误，修正误插入的成员准备代码和引导账号查询后 14 项通过。另有密码编码 14 项、契约 28 项、双站类型检查和 git diff --check 通过。
- **后续**　登录、SSO、签发和刷新隔离待 2.3。管理多候选确认与单租户限制的处理见[问题 Q4](docs/open-questions.md)。未修改 plan.md 或冻结契约。

## 2026-12-24 · 专项 2.1 · 下线管理角色授撤

- **完成时间**　2026-12-24 21:43（北京时间）
- **开发内容与变更**　删除平台角色 PUT、成员 PATCH 的 iam_role 和后端角色写入逻辑、对应审计映射及前端操作。保留成员状态、称呼与专用管理员保护。
- **测试结果**　构建通过，48 项管理 API、10 项成员、2 项浏览器通过。账号测试首轮在批量撤销发布前读取缓存，按既有 Outbox 流程补测后 14 项通过。

## 2026-12-24 · 专项 1.3 · 邀请与账号迁移

- **完成时间**　2026-12-24 21:23（北京时间）
- **开发内容与变更**　新增 Flyway V9 和同步空库 DDL。个人账号允许空密码且不得强制改密，专用账号保持非空。邀请摘要唯一，待接受按企业与手机号唯一，约束状态与时间。SSO 历史方法 UNKNOWN。
- **测试结果**　97 项迁移及支持表测试通过，补测发布基线后 InvitationMigrationIT 4 项通过。V8 升级前后账号、绑定、成员记录相同，再次迁移无操作。

## 2026-12-24 · 专项 1.2 · 接口与流程契约

- **完成时间**　2026-12-24 21:21（北京时间）
- **开发内容与变更**　OpenAPI 增加十项短信、设密、邀请操作及本人 password_set，标记旧添加成员为 deprecated，删除平台角色写接口和成员角色输入。同步业务流程、接入规范及契约评审。目标接口按阶段 4、5 接入。
- **测试结果**　28 项契约测试通过，覆盖用途输入、脱敏预览、授权、错误、旧接口及引用完整性。

## 2026-12-24 · 专项 1.1 · 管理账号与业务账号分离决策

- **完成时间**　2026-12-24 21:19（北京时间）
- **开发内容与变更**　同步需求 V1.6、专项开发计划与问题结论。个人账号仅用于业务，取消平台及租户管理角色授撤。管理入口仅允许对应专用账号使用用户名和密码。保留历史数据，个人旧角色无管理效力。覆盖此前具名管理员及跨入口复用约定。
- **测试结果**　核对两份文档各 10 条验收、引用文件和决策一致性，git diff --check 通过。

## 2026-12-24 · 企业邀请专项前置变更 · 删除平台独立建号

- **完成时间**　2026-12-24 21:12（北京时间）
- **决策与实现**　平台运维账号由数据库分别创建，使用 PLATFORM 类型、PLATFORM_SUPER_ADMIN 角色，各自凭独立用户名和密码登录。删除全局账号页建号及凭证弹窗、POST /api/admin/accounts、独立建号服务和专用审计路由。保留集合 GET、存量账号、历史审计、租户专用管理员初始化与现有成员流程。未修改数据库和 plan.md。
- **契约与范围**　同步需求 §4.1、OpenAPI、业务流程、契约评审、跨语言规范和后端说明。平台运维无需短信首次设密。旧成员入口、租户成员首次设密及既有账号的平台角色授撤见[待确认问题](docs/open-questions.md)。
- **验证结果**　24 项契约、159 项常规、100 项定向集成及浏览器测试通过，双站类型检查和构建通过。验证超管调用已删除接口返回 405 且无数据写入，真实浏览器无建号入口，两名数据库创建的运维用户可分别登录且会话身份正确。测试容器、应用和临时网关均已退出并核对端口，原有服务保留。

## 2026-12-24 · 企业邀请与双方式登录专项开发计划

- **完成时间**　2026-12-24 20:04（北京时间）
- **开发内容与变更**　新增独立的[企业邀请与双方式登录开发计划](企业邀请与双方式登录开发计划.md)，整理 8 个阶段、3 个里程碑、短信服务依赖、10 组专项验收及旧接口下线顺序。预计 IAM 侧 17～25 人日。
- **实现与测试**　仅交付计划文档，未修改 plan.md、需求或业务代码。已核对阶段、工期合计、验收编号和文件链接，未运行业务测试。

## 2026-12-24 · 企业邀请与业务双方式登录决策

- **完成时间**　2026-12-24 20:00（北京时间）
- **开发内容与变更**　更新[需求设计文档 V1.5](docs/统一身份认证文档/统一身份认证与租户授权中心需求设计文档_V1.3.md) 的成员加入、账号凭证、登录、数据模型、建议接口和验收标准。新增 INV-01～05、LOGIN-01～05。以下决策覆盖原计划中直接添加普通成员、生成员工初始密码、不接短信和仅密码登录业务 Web 的约定。专用管理员初始化和微信小程序独立绑定保持不变。
- **企业邀请**　保留成员管理，将“添加成员”改为“邀请成员”，同步下线直接写入普通成员的接口。按手机号生成默认 7 天有效的链接，由管理员手动复制发送。本人确认后才创建或复用个人账号并加入企业。已有有效成员使用其他产品无需重邀，权限由各产品独立管理。邀请可指定目标产品，接受后优先进入受邀企业，产品未授权时保留企业成员关系。
- **登录与密码**　业务 Web 默认短信验证码，也可使用手机号与密码。新员工无初始密码，可自行设置，普通员工可短信找回。管理后台仅支持账号密码，短信或邀请核验会话不能直接进入。保留已有 IAM 账号、密码、成员关系和微信绑定。
- **依赖与实施顺序**　公司短信服务已订阅，接口文档待提供。先同步契约和迁移设计，用模拟短信完成登录、密码、邀请与页面联调。待接口文档提供后接入真实服务，完成端到端验收，再切换成员入口并停用旧接口。邀请通知不接短信发送。
- **实现与测试**　本轮仅确认需求和验收范围。未修改 plan.md、代码、数据库或接口契约。已核对文档规则、验收编号和链接，git diff --check 通过。功能尚未实施，未运行业务测试。

## 2026-12-24 · 验证后关闭服务

- **完成时间**　2026-12-24 17:12（北京时间）
- **变更内容**　在 AGENTS.md 中明确，除非用户要求保持运行，验证结束后须关闭本次自行启动的服务并确认端口释放。
- **验证结果**　仅更新规则文档，未运行业务测试。

## 2026-12-24 · 保留正常日志与脱敏异常堆栈

- **完成时间**　2026-12-24 16:02（北京时间）
- **开发内容与变更**　按本次要求调整控制台日志策略，覆盖此前仅输出白名单字段和异常首帧的规则。LogSanitizer 保留格式化消息、异常原因链、附带异常和堆栈，LogRedactor 统一遮盖敏感字段、凭证和手机号。保留原有告警字段。更新 server/README.md，说明脱敏边界及 V8 后微信凭证来源。未修改 .env 和 plan.md。
- **测试结果**　159 项常规测试和 119 项相关集成测试通过。补充 JSON 请求头与状态码规则后重跑 159 项常规测试通过。本机重启后正常启动日志可读，健康接口返回 UP。未进行微信真机联调。

## 2026-12-24 · 微信小程序 AppSecret 加密存储与在线替换

- **完成时间**　2026-12-24 15:37（北京时间）
- **开发内容与变更**　更新需求、OpenAPI、DDL、业务流程、契约评审、跨语言接入规范及部署说明。登记和替换改为提交只写字段 `wechat_app_secret`，编辑页不回填。服务端使用独立的版本化主密钥加密，登录、手机号核验按需解密。绑定票据只记录配置指纹，替换后旧票据失效。日常接入无需重启。未修改 plan.md。
- **部署与迁移**　新环境由部署脚本生成 `IAM_WECHAT_KEK`，本机已在忽略提交的 .env 中补齐。升级需备份并保留原白名单与引用值至 Flyway V8 迁移完成，失败整批回滚。详见[升级与轮换说明](server/README.md#微信登录配置与手机号核验)。
- **测试结果**　通过 23 项契约测试、155 项单元测试和 185 项相关集成及浏览器测试，覆盖 V7 升级、失败回滚后重试、版本轮换、密文损坏拒绝调用微信、换密后旧票据失效、微信登录绑定与管理端操作。前端类型检查、双应用构建、deploy/tests/up_test.sh 和 git diff --check 通过。使用隔离 PostgreSQL、Redis 和模拟微信接口，未做微信真机联调或迁移实际业务库。

## 2026-12-24 · 同步多产品微信小程序实施计划

- **完成时间**　2026-12-24 14:25（北京时间）
- **开发内容与变更**　按本次明确要求更新 [plan.md](plan.md) 的客户端登记、按 AppID 独立绑定、后续接入和 AC-06 验收标准。FORM 保留为首个真机联调样板。微信开放平台和 UnionID 自动关联均不再作为新增小程序的前置条件。
- **验证结果**　对照需求 §7.3、OpenAPI 和业务登录决策核对范围，检查旧限制、验收项及文档差异。仅修改文档，未重跑业务测试。

## 2026-12-24 · 修复管理入口导航联测超时

- **完成时间**　2026-12-24 14:09（北京时间）
- **开发内容与变更**　管理端 browser.cjs 在侧栏切换和前进、后退后等租户或产品列表显示总数，再进行下一步导航。保留原有请求头、会话请求次数、整页跳转断言及 60 秒超时，业务代码和接口不变。
- **测试结果**　修前 `PortalBrowserE2E.adminEntry` 多次超时，逐条检查定位到最后一次产品列表请求。修后在原工作区单独重跑该用例通过，脚本语法及差异检查通过。

## 2026-12-24 · 多产品微信小程序接入与手机号独立绑定

- **完成时间**　2026-12-24 13:55（北京时间）
- **开发内容与变更**　按[客户端注册与业务登录决策](#客户端注册与业务登录决策)更新需求 §7.3、OpenAPI、契约评审、接入规范、业务流程及部署说明。移除 Clients.vue、ClientService 和 WechatRegistrations 中的 FORM 限制。所有业务产品均可登记小程序，登录、绑定与刷新沿用客户端登记的产品。不同 AppID 独立核验手机号并绑定同一已有账号，UnionID 仅预留。接口字段和数据库结构不变，未修改 plan.md。
- **测试结果**　153 项服务端常规测试、106 项相关集成测试（含 Chrome 管理端登记与配置替换）、22 项契约测试、8 项前端测试、双站类型检查与生产构建通过。覆盖无 FORM 时登记 POS、同号多 AppID 首绑与单独解绑、缺少订阅时拒绝绑定、租户偏好隔离、跨客户端刷新拒绝，以及停用 FORM 后同租户培训小程序仍可登录和刷新。微信接口使用模拟服务，未做真机联调。

## 2026-12-24 · IAM 用户登录与退出流程文档

- **完成时间**　2026-12-24 12:10（北京时间）
- **开发内容与变更**　新增 [IAM 用户登录与退出流程及实现方案](docs/IAM用户登录与退出流程及实现方案.pdf)，整理角色权限、管理与业务登录、微信绑定、租户切换、当前及全局退出的流程和实现位置。区分已实现功能、业务接入范围和待确认事项，未修改业务代码或契约。
- **验证结果**　逐页检查 9 页 PDF 的中文、表格与流程图，验证文本提取、书签、目录及返回链接。核对 7 份已有测试报告，共 139 项通过，本次未重跑业务测试。

## 2026-12-24 · 修复管理端导航切换时入口页闪烁

- **完成时间**　2026-12-24 12:05（北京时间）
- **开发内容与变更**　管理端 App.vue 的侧栏和首页快捷入口改为页内切换，保留当前会话，前进、后退时同步标题与菜单选中项。首次加载等待会话确认，未登录时才显示「选择管理入口」。
- **测试结果**　管理端类型检查、生产构建、2 项前端单测、153 项服务端单测和 15 项管理端 Chrome 联测通过。新增回归检查确认切换和前进后退均无整页加载或重复会话请求，延迟会话响应时不显示入口选择。本机 HTTPS 网关返回的管理端 HTML 与新构建一致。

## 2026-12-24 · 本地平台超管首次换密脚本

- **完成时间**　2026-12-24 11:35（北京时间）
- **开发内容与变更**　新增 deploy/init-platform-admin.sh、Java 换密工具、隔离测试和后端操作说明。检查其他 iam 连接及首次引导状态，隐藏输入并复用平台密码策略和编码器，事务内更新密码哈希、换密标记、账号版本及时间。
- **测试结果**　脚本语法和非交互拒绝检查通过。PostgreSQL 16 临时容器最小表测试通过，覆盖其他连接、弱密码、沿用引导密码、已有 SSO、首次更新和重复执行。未修改本机管理员账号，未执行真实登录。

## 2026-12-24 · I18 租户产品订阅并发写入修复

- **完成时间**　2026-12-24 11:30（北京时间）
- **开发内容与变更**　按后续决定实施 I18 修复，取代 11:04 的暂缓处理。订阅列表和写入响应返回 `entitlement_version`。PUT 必传 `expected_version`，仅首次开通传 0。服务端在准备和写入事务内复核版本，分开执行新建与条件更新，内容未变时保留版本。复用已有数据库字段，无需迁移。
- **管理端与契约**　管理端提交打开表单时的版本，保留提交前复查。服务端拒绝旧版本并返回 409，页面关闭旧表单、刷新订阅，等待管理员重新确认。同步更新 OpenAPI、调用示例和测试。旧调用方缺少版本时返回 400，需同步升级。
- **验证结果**　双站类型检查和构建、8 项前端测试、21 项契约测试、153 项服务端单元测试通过。首轮全量回归中，新增浏览器用例因租户重名超时。隔离测试租户并补充并发首次开通测试后，重跑全部 24 项浏览器测试和 8 项订阅服务测试通过。合并各测试类最新报告，42 个集成及浏览器测试类共 604 项通过，无跳过。
- **并发验收**　Chrome 双标签页在提交前复查通过后延迟 PUT。另一页停用或续期成功后，旧调期、旧停用均返回 409，列表保留最新状态和期限，未自动重试。并发首次开通仅一方成功，写入阶段冲突能恢复权威缓存，失败停用保留审计和限流计数，未计入成功告警。

## 2026-12-24 · 本地管理平台 HTTPS 网关联调

- **完成时间**　2026-12-24 11:25（北京时间）
- **变更内容**　确认两个本地域名已映射到回环地址，使用本机 mkcert 在 Git 忽略的 deploy/tls 下生成双域证书和私钥，启动本机 8443 Nginx 网关。
- **测试结果**　Nginx 配置检查通过。显式指定本地 CA 时，管理端和认证门户首页、管理端会话及 OIDC 发现接口均返回 200。macOS 尚未信任该证书，未验证浏览器登录。

## 2026-12-24 · I18 租户产品订阅并发写入风险裁决

- **完成时间**　2026-12-24 11:04（北京时间）
- **人工裁决**　用户确认本阶段接受 I18 的残余风险，保留 Major 定级，暂不修改代码或接口契约。该裁决仅适用于当前由授权管理员低频手工调整订阅期限和启停订阅的场景。
- **影响与复评**　若调期请求复读后、写入前，另一名管理员已停用同一租户的同一产品，延迟到达的调期请求仍可能重新启用订阅。保留现有写前复查，正式上线前或引入自动续费、批量订阅、订单驱动授权、多管理员高频协作时，重新评估服务端版本校验与冲突处理。
- **验证情况**　前次已用 Chrome 双标签页和模拟接口复现该时序。本次仅更新裁决记录，核对了原快照和回归报告。风险仍存在，人工接受不等于自动门禁通过。

## 2026-12-24 · 管理端退出异常时的跨页凭证清理

- **完成时间**　2026-12-24 10:53（北京时间）
- **开发内容与变更**　管理端在两种退出请求结束时统一清除本页状态并通知同源页面，退出结果未知时提示重新核实。普通请求收到 401 也通知其他页面移除凭证。通知仅包含失效原因，接收页不重发请求。
- **测试结果**　双站类型检查与构建、8 项前端测试、20 项契约测试和部署回归通过。Chrome 使用模拟响应对比修复前后构建，确认退出 503 和列表 401 下，广播与存储事件两种方式均从保留密钥弹窗变为移除弹窗，提示区分退出未确认和登录失效。journey.cjs 补充上述两种响应下初始密码与复制按钮的跨页清理断言。

## 2026-12-24 · 管理端订阅、会话与名称校验审查修复

- **完成时间**　2026-12-24 10:49（北京时间）
- **开发内容与变更**　订阅读取防重，刷新产品列表时同步读取订阅，保留分页与搜索。提交前复读所选产品的订阅，状态、期限或是否存在发生变化时停止提交并提示重新确认。现有完整 PUT 接口未变，复读与写入之间仍可能出现并发修改。
- **实现功能**　同源管理页在退出成功或重新发起登录时通知其他标签页清除登录状态与凭证弹窗。退出请求失败时保留结果未确认的提示。租户及客户端名称改按 Unicode 码点校验上限。部署测试增加签发方精确值及五项配置唯一性校验。
- **测试结果**　双站类型检查和构建、8 项前端测试、20 项契约测试、153 项服务端常规测试、23 项 Chrome 联测及部署脚本、Redis ACL、双域网关、Compose 配置检查通过。新增场景覆盖旧表单提交、延迟及失败读取、断网退出、跨页凭证清理和扩展汉字边界。另以模拟数据验证两种跨页通知方式均移除客户端密钥弹窗。

## 2026-12-24 · 修复本地管理端会话 503

- **完成时间**　2026-12-24 10:36（北京时间）
- **开发内容与变更**　根目录本机 .env 补充 IAM_ISSUER，local 配置显式映射到 iam.issuer。deploy/up.sh 首次生成配置时写入本地认证网关地址，后端 README 补充旧环境配置说明。
- **测试结果**　启动脚本语法检查通过。临时实例验证后重启本地 8080 服务，OIDC 发现返回 https://auth.iam.test:8443，直连和经 localhost:5175 请求管理端会话均返回 200 和未登录状态，代理保留 CSRF 响应头。未执行完整 HTTPS 登录。

## 2026-12-24 · 管理端本地会话请求转发

- **完成时间**　2026-12-24 10:33（北京时间）
- **开发内容与变更**　管理端 Vite 将 `/bff/admin/` 转发到本机 8080，保留原路径和浏览器 Origin。补充本地联调说明。
- **测试结果**　管理端类型检查通过。实测 5175 的会话请求由 404 变为与直连 8080 一致的 503。后端健康检查 200，OIDC 发现接口 503，本地 .env 未设置签发方，尚未确认进程环境，未验证登录。

## 2026-12-24 · Web 开发与预览端口自动递增

- **完成时间**　2026-12-24 10:31（北京时间）
- **开发内容与变更**　门户和管理平台的 Vite 开发与预览服务关闭严格端口限制，保留默认端口，占用时逐个递增。更新 web/README.md 的访问说明。
- **测试结果**　连续占用两个端口后，门户开发与预览分别启动在 5175、4175，管理平台分别启动在 5176、4176，四个首页请求均返回 HTTP 200。

## 2026-12-24 · 3.5-A10 · 公共管理平台综合联调与回归

- **完成时间**　2026-12-24 10:03（北京时间）
- **开发内容与变更**　App.vue 归并角色导航，Subscriptions.vue 简化产品与订阅合并，Accounts.vue 对齐建号响应，Products.vue 提示新产品查询编码。journey.cjs 和 PortalBrowserE2E 增加跨角色联调，管理页面测试按查询结果定位数据，前后端 README 更新双站构建与联测步骤。
- **测试结果**　双站构建、8 项前端测试、153 项常规服务端测试、10 个相关测试类共 186 项集成测试（含 23 项 PortalBrowserE2E）、20 项契约测试及双域网关检查通过。Chrome 经真实 HTTPS 网关、Portal、BFF 和隔离 PostgreSQL、Redis 验证双标签页预查后创建冲突、退出失效、无订阅新租户管理员首次改密、添加成员及列表脱敏，核对数据库角色和租户归属。修正依赖首页排序和完整手机号的测试断言后重跑通过，布局覆盖 320～1280 像素六档宽度。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A9 · 授权状态运维

- **完成时间**　2026-12-24 09:55（北京时间）
- **开发内容与变更**　Operations.vue 和 App.vue 限平台管理员及超管查看 Outbox 和超时 Guard。弹窗复核状态键及适用操作号，确认后单条重试或恢复，失败不自动重发，成功复读两张列表。
- **测试结果**　operations.cjs 验证两次取消均零写入、两次确认各一次提交，数据库记录清理、Redis ACTIVE、逐条审计成功。含审计员隔离共 2 项 Chrome、17 项 Guard、4 项 Outbox 集成和 3 项 BFF 单测通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A8 · 签名密钥与审计

- **完成时间**　2026-12-24 09:54（北京时间）
- **开发内容与变更**　Keys.vue、Audit.vue 和 App.vue 实现签名密钥元数据查询及确认轮换，审计按请求、动作、租户和操作者筛选，审计员仅可访问首页及日志。
- **测试结果**　keys.cjs、audit.cjs 与 PortalBrowserE2E 分别验证取消和确认轮换、原密钥仅验签且唯一新签名密钥、一次成功审计，以及审计员导航与直接访问限制、查询和请求 ID 定位。两轮六档宽度及 BFF 单测通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A7 · OAuth 客户端管理

- **完成时间**　2026-12-24 09:52（北京时间）
- **开发内容与变更**　Clients.vue、App.vue 新增业务客户端查询、登记、配置替换、只读标识复制和 Web 密钥轮换。小程序仅关联 FORM，填写服务端配置引用。预置管理客户端只读，客户端无启停。
- **测试结果**　clients.cjs 与 PortalBrowserE2E 验证管理客户端无写按钮、Web 登记、复制、替换和轮换后标识不变，关闭后移除密钥，小程序登记及配置更新无 IAM 密钥。数据库检查两类登记，六档宽度和 3 项 BFF 测试通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A7 前置 · 管理平台自身客户端只读

- **完成时间**　2026-12-24 09:51（北京时间）
- **开发内容与变更**　按用户确认，iam-admin-web 的回调和密钥由部署运维人员维护。BffProxyController 在转发前拒绝自身客户端写入，复用本地拒绝审计。server/README.md 说明边界，原管理 API 保持不变。
- **测试结果**　24 项 AdminBffIT、3 项 BFF 客户端单测通过。确认两类操作均返回 403、逐条记录当前操作者和请求 ID、注册密钥哈希和回调未变，业务客户端可替换配置及轮换。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A6 · 租户成员

- **完成时间**　2026-12-24 09:46（北京时间）
- **开发内容与变更**　Members.vue、App.vue 仅向租户管理员展示本租户成员列表、按手机号添加及选填名称、禁用与恢复、管理角色授撤和软删除。仅创建新账号展示 Credentials，复用及重新加入不展示密码。
- **测试结果**　members.cjs 和 PortalBrowserE2E 实际走完新建、禁用、恢复、授予管理员、移除并重新加入，确认原关系版本 6、普通成员身份、清除移除时间、免强制改密，六档宽度和 3 项 BFF 测试通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A5 · 全局账号与平台权限

- **完成时间**　2026-12-24 09:45（北京时间）
- **开发内容与变更**　Accounts.vue、App.vue、api.ts 接入脱敏查询、个人建号和一次性凭证、账号启停、角色授撤、核验后重置和微信解绑。角色操作限定超管，按服务端 must_change_password 提示。修复 Vue 代理对象比较导致绑定列表不展示。
- **测试结果**　accounts.cjs 和 PortalBrowserE2E 完成真实建号、启停、授审计员、重置和解绑，数据库确认账号状态、待改密、角色及绑定删除，六档宽度和 3 项 BFF 测试通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A4 · 租户订阅

- **完成时间**　2026-12-24 09:43（北京时间）
- **开发内容与变更**　Tenants.vue 进入 Subscriptions.vue，在分页产品列表合并指定租户的订阅状态。按 UTC 整秒提交完整窗口，明确永久才发送 null。停用原样保留时间，允许恢复和调整期限。
- **测试结果**　subscriptions.cjs、PortalBrowserE2E 验证倒序拒绝、限期开通、停用及恢复永久订阅，重新查询一致，数据库核对起点、空截止、ACTIVE 及版本 3，六档宽度和 3 项 BFF 测试通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A3 · 产品目录

- **完成时间**　2026-12-24 09:41（北京时间）
- **开发内容与变更**　Products.vue、App.vue 和 api.ts 接入平台产品查询、新建、改名及全局启停，校验编码且保留 IAM_ADMIN。停用前说明影响范围。
- **测试结果**　products.cjs 与 PortalBrowserE2E 真实建产品、查找、改名、停启通过，数据库核对最终名称与状态，六档宽度及 3 项 BFF 测试通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A2 · 租户管理

- **完成时间**　2026-12-24 09:40（北京时间）
- **开发内容与变更**　Tenants.vue 复用 tenantCode.ts 校验与预览，按序号丢弃过期预查，提交冲突提示换码。Records.vue、Editor.vue、Credentials.vue 负责分页、表单防重和一次性凭证复制。api.ts 只通过同源 BFF 读写。
- **测试结果**　Chrome 真实建租、保留码及重码拒绝、更名、停启、复制与关闭后移除明文通过。PostgreSQL 联表核对编码、启用状态、用户名、强制改密和管理员关系；3 项 BFF 测试通过。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5-A1 · 公共管理平台入口与会话

- **完成时间**　2026-12-24 09:38（北京时间）
- **开发内容与变更**　App.vue、api.ts、main.ts 替换占位页，使用 BFF 同源会话、双入口登录、角色导航及两种退出。复用 Portal 品牌图，接入青楚浅色变量和带许可的图标。PortalBrowserE2E 与两站 browser.cjs 加载真实管理页面。按本次确认，A9 纳入 Outbox 与 Guard，限有权平台管理员，写入需二次确认。
- **测试结果**　2 项 Chrome 联测和 3 项 BFF 客户端测试通过。平台无租户、租户无订阅均可登录，跨入口纠正、图标和六档宽度通过。退出后数据库核验 SSO 清理与账号版本，浏览器核验 Cookie 清除。管理端类型检查与生产构建、租户编码单测、git diff --check 通过。未修改冻结契约。

## 2026-12-24 · 3.5 Portal 上下文拒绝审计与联测复核

- **完成时间**　2026-12-24 09:08（北京时间）
- **开发内容与变更**　Portal 初始化返回 403 时按请求 ID 独立审计，只有经核实的账号才记入操作者。浏览器测试将 Playwright 临时资料、网关配置和证书统一交给 JUnit 回收。KeyRotationIT 新增签发前拒绝断言，并在正向验证前同步第二实例的模拟时钟，避免轮换跨秒造成误报。保留原有断言和生产验签规则。
- **测试结果**　修前复现超管改密初始化、跨来源初始化两类拒绝均缺少审计。修后通过 42 项验签、轮换、Portal 与本人查询集成测试及 3 项 BFF 客户端测试。浏览器临时目录和端口释放用例通过，Chrome 模拟 429 验证登录和改密表单的倒计时及手动重试通过。

## 2026-12-24 · 3.5、3.6 Portal 与管理端 BFF 审查修复

- **完成时间**　2026-12-24 08:56（北京时间）
- **开发内容与变更**　管理代理与退出先核对已验签的 AT 到期时间，旧密钥退出验签窗口后仍可合并刷新。管理会话查询在同一快照检查保护状态、授权及角色，临时保护返回 503 并保留会话。BFF 对本地拒绝补记独立审计。Portal 登录和改密按 Retry-After 倒计时并暂停提交。浏览器联测由 JUnit 托管临时目录，异常结束时清理子进程并检查端口释放。
- **测试结果**　修前复现密钥轮换后代理失败、临时保护误清会话和回调拒绝缺少审计。修后 23 项 AdminBffIT、11 项 PortalBrowserE2E（含进程清理）、3 项 AdminBffClientTest、8 项前端测试和 Portal 生产构建通过。未修改 plan.md、冻结契约或表结构。

## 2026-12-23 · 3.6.6 · 管理端 BFF 与 Portal 端到端联调及回归

- **完成时间**　2026-12-23 20:37（北京时间）
- **开发内容与变更**　PortalBrowserE2E、browser.cjs 用真实 Chrome 和双域 HTTPS Nginx 验证平台与租户入口、管理查询、Cookie 轮换与隔离、旧 CSRF 拒绝、单次退出交接 Portal /logout 及全部退出。管理域只用空白文档发起同源请求。AdminBffIT 和 AdminBffResponseChecks 对真实兑换和刷新结果逐项验证必填、禁止字段及作用域。BffTransport 延后检查实际监听端口以兼容无监听器的测试上下文。server/README.md 补充调用方式和部署条件。
- **测试结果**　综合回归 153 项常规和 196 项相关集成测试全部通过，零跳过，含 20 项 AdminBffIT、10 项真实浏览器测试。另通过 20 项冻结契约测试、网关隔离测试、Portal 类型检查和生产构建、git diff --check。未修改 plan.md、冻结契约、数据库结构或公共管理平台前端。

## 2026-12-23 · 3.6.5 · 单次退出和全部退出

- **完成时间**　2026-12-23 20:32（北京时间）
- **开发内容与变更**　AdminBffSecurity、BffLogoutController 开放同源 CSRF 保护的两条 POST 路由。仅用服务端 AT 调用现有退出接口，清管理 Cookie 与 Redis 会话。单次成功返回固定 Portal /logout 供顶层导航，全部成功返回 204。结果不明不重发、不报告成功。
- **测试结果**　25 项常规、18 项 AdminBffIT、16 项 LogoutIT、16 项 PortalSessionIT 及 git diff --check 通过。单次退出仅撤销当前 sid，保留另一浏览器和 Portal SSO。全部退出版本只增一次、所有 sid、RT、SSO 失效。无冻结契约变更。

## 2026-12-23 · 3.6.4 · 跨实例合并刷新

- **完成时间**　2026-12-23 20:31（北京时间）
- **开发内容与变更**　BffAuthorized 为会话查询和代理统一处理明确的 TOKEN_EXPIRED。BffSessions 按 sid 获取 Redis 锁并原子比较密文，刷新期间仅留短时占位，失败不恢复旧 RT。BffTokens、AccessTokenVerifier 核验轮换结果、原入口、租户、sid、版本及可选 ID Token。失效 401 清理本地会话，403 保留。
- **测试结果**　19 项常规、14 项 AdminBffIT、36 项 RefreshTokenIT 和 git diff --check 通过。双 Spring Boot 实例 10 路并发读写只消费 1 条 RT、保留 1 条可用 RT、记录 1 次成功创建。租户刷新及撤权后不重试通过。无冻结契约变更。

## 2026-12-23 · 3.6.3 · 管理 API 代理

- **完成时间**　2026-12-23 20:28（北京时间）
- **开发内容与变更**　AdminBffSecurity、BffProxyController、BffSessions 接入 /bff/admin/api/admin/**。限制路径、请求方法和 JSON，校验 Cookie、Origin、CSRF，拒绝浏览器的 Authorization。仅由服务端携带 AT 调用原管理链，保留业务状态码、响应体和 Retry-After，禁止缓存。
- **测试结果**　19 项常规、12 项 AdminBffIT、50 项 AdminApiIT 和 git diff --check 通过。验证真实建租户只写一次成功审计、冲突和更名、跨租户拒绝、成员版本失效和拒绝混合凭证。未改冻结契约。

## 2026-12-23 · 3.6.2 · 授权回调、令牌校验和会话轮换

- **完成时间**　2026-12-23 20:27（北京时间）
- **开发内容与变更**　BffLoginController 先原子消费与浏览器绑定的 state。BffTransport 通过本实例回环端口调用真实令牌端点。BffTokens、AccessTokenVerifier 核验响应、管理 AT、ID Token 签名及 nonce、当前会话与 RT 摘要。BffSessions 加密保存会话并轮换 Cookie，页面仅获取角色和租户摘要。
- **测试结果**　Maven 清理旧编译产物后 19 项常规、52 项集成测试通过，覆盖两个入口、错误 nonce、并发回调只建一条会话、跨 Cookie 密文隔离及非法 UUID。git diff --check 通过，未改冻结契约。

## 2026-12-23 · 3.6.1 · 管理站点预会话和授权发起

- **完成时间**　2026-12-23 20:22（北京时间）
- **开发内容与变更**　新增专用安全链、BffBrowser、BffLoginController。GET /bff/admin/session 发放独立 Cookie 和 CSRF，POST /bff/admin/login 仅接受 platform 或 tenant。精确核对注册地址后生成 S256 授权地址，Redis 保存 5 分钟登录事务，每个预会话保留最新一次。BrowserOrigin 共用原 Portal 规则，未改管理前端。
- **测试结果**　19 项常规、4 项 AdminBffIT、5 项 PortalContextIT 和 git diff --check 通过。校验两种入口真实 SAS 预会话、摘要与参数隔离、重复字段、CSRF、过期和登记不匹配。未修改冻结契约。

## 2026-12-23 · 3.5 Auth Portal · 真实前后端联调与综合回归

- **完成时间**　2026-12-23 20:10（北京时间）
- **开发内容与变更**　补充无预会话、混合凭证、超级管理员改密限制及五类页面的六档宽度检查，收窄前端写入路径和来源信息。更新 web/README.md 和 server/README.md 的页面流程、初始化及联测说明。未改 plan.md、冻结契约、数据库结构及管理平台代码。
- **测试结果**　153 项 Java 常规测试、120 项 Portal 相关集成测试全部通过，零跳过。其中 8 项 Chrome 测试使用真实 HTTPS Nginx、Spring Boot、PostgreSQL 与 Redis，未模拟业务接口。20 项 Python 契约、4 项前端、双站类型检查、Portal 生产构建、网关隔离及 git diff --check 均通过。验收到 SAS 向登记地址返回 302 和 Portal 单独清理 SSO。未覆盖 BFF 回调处理或 BFF 发起退出。3.6 继续暂停，管理平台前端待 3.6 验证后再开发。

## 2026-12-23 · 3.5 第 4 项 · Portal /logout

- **完成时间**　2026-12-23 20:07（北京时间）
- **开发内容与变更**　Logout.vue 接收固定 /logout 顶层导航，用户确认后通过同源 CSRF POST 调用 /api/auth/logout，只清当前 SSO。成功停留在完成页，无会话和异常分开展示。仅访问链接不撤销会话，未实现 BFF。
- **测试结果**　Chrome 联测核对仅一次 POST、无 Authorization、清除 Cookie、刷新不重发、不自动重登、下一次授权需登录，数据库核对另一 SSO 和账号版本未变。连同 LogoutIT、PortalSessionIT 共 33 项集成测试、5 项架构、4 项前端、构建及差异检查通过。BFF 发起导航留待 3.6。

## 2026-12-23 · 3.5 第 3 项（租户确认）· 管理入口选择租户

- **完成时间**　2026-12-23 20:06（北京时间）
- **开发内容与变更**　SelectTenant.vue 只接受 TENANT 入口确认步骤，通过 /api/iam/me 重新查询候选，明确选择后仅提交 tenant_id，确认成功再续接授权。业务入口保持自动选择。
- **测试结果**　1 项 Chrome 联测覆盖刷新后确认和 SSO 再次确认。核实仅显示两个可管理租户，授权记录均为选中租户，未写业务偏好且仅创建一条 SSO。24 项 WebLoginIT、10 项 CurrentIdentityIT、5 项架构、4 项前端、构建及差异检查通过。无契约偏差。

## 2026-12-23 · 3.5 第 3 项（改密）· 强制改密与自助改密

- **完成时间**　2026-12-23 20:05（北京时间）
- **开发内容与变更**　Password.vue 和 password.ts 按账号类型验证新密码，旧密码原样提交。改密成功后清空表单，强制改密按原授权请求重新登录，自助改密提示返回原应用。浏览器用例核对账号版本、改密标记和 SSO 撤销。
- **测试结果**　修正临时网关端口冲突和测试标签页导航竞争后，5 项 Chrome 联测全部通过，另有 16 项 PasswordIT、5 项架构、4 项前端、构建及差异检查通过。未改冻结契约。

## 2026-12-23 · 3.5 第 2 项 · 登录、授权续接和拒绝提示

- **完成时间**　2026-12-23 20:02（北京时间）
- **开发内容与变更**　Portal 用独立 Vue 页面替换预览，按入口校验登录标识，凭 Cookie 和 CSRF 登录，复核轮换后的会话再续接 SAS。使用青楚字标和小青标准半身图。网关为浏览器授权导航保留 403 并展示提示，接口调用仍返回 JSON。新增独立 PortalBrowserE2E 与 browser.cjs。
- **测试结果**　调整测试进程的 Node 版本和域名解析，修正网关二次错误跳转后，3 项 Chrome + HTTPS Nginx + Spring Boot 实测全部通过，覆盖业务、平台、无租户、错误密码、SSO 拒绝、原 state 和六种宽度。5 项架构、2 项前端、构建、网关隔离及差异检查通过。仅验证到 SAS 返回登记回调，不含 BFF。

## 2026-12-23 · 3.5 第 1 项 · Portal 同源初始化

- **完成时间**　2026-12-23 19:58（北京时间）
- **开发内容与变更**　经确认新增 GET /api/auth/portal-context。按 X-Portal-Page 区分授权流程、改密和退出，复用会话校验，响应禁缓存，按 Cookie 提供 CSRF 和页面所需字段。前端只接受原站授权路径。未修改冻结文档，管理端前端待 3.6 真实接口验证后再开发。
- **测试结果**　5 项架构测试、4 项 PortalContextIT、25 项 WebSasIT、2 项前端测试、Portal 类型检查和 git diff --check 通过。数据库和 Redis 使用隔离容器，页面联调在各页面步骤验证。

## 2026-12-23 · 同步微信首次绑定的实施计划与验收标准

- **完成时间**　2026-12-23 16:37（北京时间）
- **变更内容**　按本次授权更新 [plan.md 阶段 3.4](plan.md#L256) 和 [AC-06](plan.md#L416)。手机号核验仅确定待绑定账号。预选租户后，在签发事务内复核登记映射、产品和账号，再写入首次绑定。绑定、会话和最近租户一并提交或回滚，已消费的绑定凭证不恢复。仅同步文档，服务端行为不变。
- **测试结果**　已对照需求 §7.3、服务端实现及微信首绑回滚用例核对写入顺序。20 项 Python 契约测试及 `git diff --check` 通过，未重跑 Java 集成测试。

## 2026-12-23 · 取消客户端独立启停（服务端与数据库）

- **完成时间**　2026-12-23 15:46（北京时间）
- **开发内容**　移除客户端启停接口、专用审计动作及登记和列表的 `status` 字段。Web 授权与兑换、微信登录与绑定、会话签发、刷新和租户切换均保留客户端登记与归属校验，业务可用性由产品和租户订阅共同决定。管理端继续按角色授权。
- **迁移范围**　[Flyway V7](server/src/main/resources/db/migration/V7__drop_client_status.sql) 仅删除 `iam_client_metadata.status`，保留 V1～V6 及 V3 引导校验。已确认无存量业务客户端，移除关联会话处置的待确认项，无需迁移或批量撤销会话。
- **回归覆盖**　验证新库及 V6 升级、旧接口返回 404、登记与列表无状态字段。通过管理接口验证产品停用影响全部租户，停订仅影响对应租户。恢复后两端可重新获取凭证，旧访问令牌和刷新令牌仍失效。产品停用期间重放已消费的刷新令牌仍撤销所属会话。
- **测试结果**　首轮仅 `KeyRotationIT` 第 157 行报 `INVALID_TOKEN`，未改密钥轮换代码及其测试。全量复跑 `mvn -o -Pintegration clean verify` 通过，153 项常规测试、546 项集成测试均零跳过。20 项 Python 契约测试、OpenAPI 引用与 SQL 差异检查、`git diff --check` 均通过。迁移在隔离容器内验证，未操作持久数据库。微信上游使用模拟响应，未做真机联调。

## 2026-12-23 · 明确微信首次绑定的写入顺序与回滚范围

- **完成时间**　2026-12-23 15:27（北京时间）
- **变更内容**　修订[需求 §7.3](docs/统一身份认证文档/统一身份认证与租户授权中心需求设计文档_V1.3.md#L315)第 3～5 步。手机号核验仅确定待绑定账号。首次绑定在复核登记映射、产品和账号后写入，已绑定登录复核原绑定。绑定、会话和最近租户在同一事务中提交，失败时一起回滚，已消费的绑定凭证不恢复。仅修订文档，现有服务端行为不变。
- **测试结果**　已对照微信绑定接口、服务端事务和回滚用例核对流程。20 项 Python 契约测试及 `git diff --check` 通过。本次未重跑 Java 集成测试。

## 2026-12-23 · 取消客户端独立启停（文档与契约）

- **完成时间**　2026-12-23 15:12（北京时间）
- **业务决策**　[客户端注册与业务登录决策](#客户端注册与业务登录决策)已更新。业务 Web 和小程序共用产品及租户订阅状态。全局停用产品影响所有租户，停用订阅只影响指定租户的该产品。管理客户端不关联业务产品。产品恢复不重开已停用的订阅，旧凭证仍失效，产品停用期间仍需检测刷新令牌重放。
- **变更内容**　按本轮授权同步需求、[实施计划](plan.md#L177)、业务流程、跨语言接入规范、契约复核及服务端说明。OpenAPI 移除客户端启停路径及登记、列表中的 `Client.status`，SQL 空库基线移除 `iam_client_metadata.status`。同步更新客户端契约测试，保留产品与订阅启停校验。
- **实施范围**　本次仅完成文档、契约与对应测试。服务端改动与 Flyway V7 迁移另记。
- **测试结果**　20 项 Python 契约测试全部通过，其中客户端 9 项。已核对 OpenAPI 重复键、379 处引用、42 个组件 Schema、52 个操作的文档索引及 SQL 基线差异，`git diff --check` 通过。未执行数据库迁移、Java 集成测试和跨端联调。

## 2026-12-23 · 3.4 微信绑定、并发解绑和刷新撤销审查修复

- **完成时间**　2026-12-23 13:58（北京时间）
- **开发内容与变更**　首次绑定在匹配手机号后和事务写入前复核超级管理员保护。微信登录签发先锁账号行，再复核身份，与管理员解绑采用相同锁序。小程序刷新区分登记归属和启用状态，停用期间仍处理已消费凭证的重放，普通刷新继续拒绝。同步服务端说明，未修改数据库结构和对外契约。
- **测试结果**　隔离副本中 3 项新增回归均复现，修复后 3 项及 12 项微信兑换测试通过。原快照 153 项常规、18 项契约测试通过，538 项集成测试中 KeyRotationIT 第 157 行一次报 INVALID_TOKEN，单独复测 9 项通过。修复后全量验证和独立复核结果见本次审查记录。微信接口使用模拟响应，未做真机联调。

## 2026-12-23 · 3.4 第 6 项 · 智能填报小程序服务端联测与全量回归

- **完成时间**　2026-12-23 13:41（北京时间）
- **开发内容与变更**　MockWechatServer 在网络层模拟登录码、稳定令牌及手机号接口，WechatLoginIT 串联真实适配器、IAM HTTP、PostgreSQL 和 Redis，覆盖无 unionid 首绑、刷新、切换、成员移除重加、再次登录、重复字段、响应协商及核验失败后重用。按既定决策自动选租户，未修改 plan.md、冻结契约或数据库结构。
- **测试结果**　首轮 153 项常规测试通过，538 项集成测试中仅 KeyRotationIT 第 157 行报 INVALID_TOKEN，疑似测试时钟固定在签发前跨秒。未改密钥代码和测试，单独复测 9 项通过。再次执行 mvn -o -Pintegration clean verify，153 项常规、538 项集成测试全部通过，零跳过。另有 18 项契约测试和 git diff --check 通过。3.4 服务端自动化验证完成，微信真机及业务小程序联调仍待后续阶段。

## 2026-12-23 · 3.4 第 5 项 · 小程序刷新与重放撤销

- **完成时间**　2026-12-23 13:32（北京时间）
- **开发内容与变更**　WechatController 与 WebLoginSecurity 接入 POST /api/auth/refresh。三个入口共用严格 JSON 和响应协商。仅启用的 FORM 小程序可调用已有 refreshMini，刷新沿用原租户且 tenant_fallback 固定为 false。同步 server/README.md。
- **测试结果**　5 项架构、55 项刷新和微信 HTTP 集成、2 项租户回退契约测试通过。验证四项版本变更均不消费原 RT，跨客户端拒绝，轮换不覆盖偏好，重放返回 401 并独立撤销原 sid，新切换会话不受影响。

## 2026-12-23 · 3.4 第 4 项 · 首次手机号绑定与敏感操作保护

- **完成时间**　2026-12-23 13:31（北京时间）
- **开发内容与变更**　WechatBindingService 通过已有 WechatPhoneVerifyProvider 核验手机号。WechatIdentities 匹配已有个人账号并依靠双向唯一约束防并发冲突，身份、会话及偏好同事务提交。接入绑定 HTTP 路由、未建号固定提示、摘要限流、冲突及重复 429 告警和拒绝审计，更新 server/README.md。
- **测试结果**　52 项常规、25 项集成测试通过。验证首次绑定与再登录、伪造字段、未建号、停用、零租户、凭证消费、映射变化、双向冲突、并发与告警脱敏。注入最近租户写入失败，身份与会话均回滚。未做微信真机联调。

## 2026-12-23 · 3.4 第 3 项 · 微信登录与业务租户签发

- **完成时间**　2026-12-23 13:29（北京时间）
- **开发内容与变更**　WechatController、WechatLoginService 和 WebLoginSecurity 接入登录、未绑定 409 及拒绝审计。LoginFailures 在身份核验前检查 IP。RefreshTokenStore 复用授权锁和会话事务保存最近租户，切换与微信登录共用 BusinessTokens。同步 server/README.md。
- **测试结果**　25 项常规测试和 WechatLoginIT、WebLoginIT、SwitchTenantIT 共 36 项集成测试通过。覆盖伪造输入、错误类型、登录码交换时映射变更、限流、无租户、跨端偏好与回退，拒绝时无新会话或偏好。微信调用使用模拟值。

## 2026-12-23 · 3.4 第 2 项 · 微信身份查询与一次性凭证

- **完成时间**　2026-12-23 13:27（北京时间）
- **开发内容与变更**　WechatIdentities 按 provider、app_id、openid 查询归属。WechatBindingTickets 用 32 字节随机值签发凭证，Redis 仅以摘要建键，保存注册映射和 openid，原子检查 TTL 并消费。
- **测试结果**　5 项架构测试、3 项 PostgreSQL 和 Redis 集成测试通过。验证应用隔离、忽略 unionid、300 秒 TTL、过期、重复使用与并发仅一次成功。

## 2026-12-23 · 3.4 第 1 项 · 小程序注册校验与登录码兑换

- **完成时间**　2026-12-23 13:26（北京时间）
- **开发内容与变更**　WechatRegistrations 核对 SAS 登记、启用的 FORM 与 WECHAT_MINI，按允许的服务端引用解析 AppSecret。WechatCodeExchange 和 WechatPhoneVerifyProvider 复用 HTTP 配置，登录码只换取 openid。server/README.md 记录密钥引用配置。
- **测试结果**　微信模拟响应和架构共 32 项、WechatRegistrationsIT 1 项通过，覆盖类型、停用、配置隔离和异常脱敏。未写入身份记录，未做微信真机联调。

## 2026-12-23 · 3.3 未提交变更审查与单层代理登录限流

- **完成时间**　2026-12-23 12:04（北京时间）
- **认证与授权**　强制改密拒绝复用当前密码，普通自助改密策略不变。签码使用 Portal SSO，取消额外的 Servlet 会话登记。统一 SAS 授权参数名的解码，保留原 state 和 nonce，补记 SAS 内部拒绝及本人查询越权审计。授权码兑换在最后写库后复核 AT 期限，到期回滚。
- **输入与响应**　登录、确认、改密和切换共用严格的 UTF-8 单文档解析，登录在写入前检查响应格式。不可存储的管理用户名走失败计数。本人查询按原文校验路径租户 UUID。
- **人工决策与配置**　按本次确认实现单层 Nginx 来源识别。登录限流只对配置的直接代理使用其覆盖的单个 X-Real-IP，默认白名单为空。账号额度跨 IP 共享，审计仍记录连接对端。server/README.md 和 deploy/README.md 补充配置及核验步骤，未启用全局转发头解析。
- **测试结果**　原始快照 121 项常规、493 项集成和 18 项契约测试通过。隔离副本新增回归后复现 15 项失败或错误。修复后定向 9 项应用及架构测试、81 项认证相关集成测试通过，另有 20 项来源 IP 单测和 4 项 HTTP 集成测试通过。全量重验与独立复核结果见本次审查记录。未配置实际代理地址，未进行多来源网关联调、真实浏览器及外部 BFF 验收。并发轮换失败仍可能留下未交付的 SSO 行，失败请求不会获得该 Cookie。

## 2026-12-23 · 3.3 第 7 项 · 服务端授权链路与全量回归

- **完成时间**　2026-12-23 11:51（北京时间）
- **实现与变更**　WebSasIT 增加三条真实 HTTP 链路，验证未登录授权跳转、Cookie 轮换、密码登录、原请求续接、回调 state、兑换与 nonce、本人查询、切换及独立退出、下一次 SSO 使用最近租户，另测租户管理确认和强制改密后重新登录。server/README.md 说明测试方法及浏览器联调边界。
- **测试已完成**　首轮强制改密用例错误地在清除 Cookie 后继续携带旧值，已改为校验清除响应、旧凭证重放返回 401 和无 Cookie 重新登录。20 项 WebSasIT 复验通过。Maven integration clean verify 构建成功，121 项常规、493 项集成测试均通过，无失败、错误或跳过。另有 18 项契约测试通过，git diff --check 通过。
- **范围与偏差**　完成 3.3 IAM 服务端开发和自动化回归。未修改 plan.md、冻结契约及数据库结构。测试客户端读取初始 302 响应头并保存原授权请求。静态 Portal 页面不能直接读取上一跳响应头，3.5 仍需完成同源 CSRF 注入与原请求恢复。未签收真实浏览器、管理及业务 BFF 和业务本地权限隔离联调。

## 2026-12-23 · 3.3 第 6 项 · 业务租户切换

- **完成时间**　2026-12-23 11:46（北京时间）
- **实现与变更**　SwitchTenantController 与 WebLoginSecurity 接入 Bearer AT 切换及审计。AccessTokenVerifier 与 CurrentIdentityController 共享单一 Bearer 头校验。RefreshTokenStore 复用签发逻辑，在新旧会话状态锁内校验来源和目标，继承原绝对期限并保存新版本。SasCodeProvider 和切换共用同一最近租户写入逻辑。更新 server/README.md。
- **测试已完成**　SwitchTenantIT、WebSasIT、WebAuthFixture 等覆盖目标失权、跨产品隔离、同产品跨端偏好、锁等待跨过订阅截止、原会话保留、新旧凭证独立刷新与退出。首轮 6 项常规及 29 项集成测试通过，补充后复验 6 项常规、66 项集成及 18 项契约测试通过。核对事务回滚、期限、审计与响应字段，git diff --check 通过。未改冻结契约。业务 BFF 与页面联调仍属后续阶段。

## 2026-12-23 · 3.3 第 5 项 · 本人上下文查询

- **完成时间**　2026-12-23 11:42（北京时间）
- **实现与变更**　CurrentIdentityController、WebLoginSecurity 接入本人、租户产品及成员关系查询。TenantAuthorizationFlow 复用候选规则，PortalSession 复核原会话，MemberService 复用脱敏投影并兼容无手机号的专用账号。更新 server/README.md。
- **入口处理**　按讨论的授权跳转场景继续。业务 BFF 使用 AT，IAM 按会话和产品实时查询，不缓存本人响应。Portal Cookie 限于有效且已认证的授权预会话，缺少入口时拒绝。未新增独立门户场景或修改冻结契约。
- **测试已完成**　WebAuthFixture 与 PasswordIT 共享签发辅助方法。121 项常规、39 项首轮集成及 18 项契约测试通过。补充待确认期间强制改密和专用账号用例后，5 项架构和 7 项 CurrentIdentityIT 全部通过。核对租户隔离、订阅截止、保护态、失效凭证和响应字段，git diff --check 通过。

## 2026-12-23 · 3.3 登录和租户确认拒绝审计（I21）

- **完成时间**　2026-12-23 11:36（北京时间）
- **变更与结果**　密码和账号状态校验通过，或服务端确认有效的待选租户预会话后，按请求保留已核实的账号 ID。后续授权拒绝可按操作者追溯，错误密码仍不记录操作者，拒绝时不采信请求中的租户。
- **测试已完成**　修复前复现平台权限拒绝时操作者为空。修复后 5 项架构测试和 27 项登录、告警集成测试通过，覆盖错误密码、平台权限不足和无效租户选择。

## 2026-12-23 · 本地 OpenAPI 可视化文档

- **完成时间**　2026-12-23 11:36（北京时间）
- **开发内容与变更**　Docker Compose 增加可选 `docs` profile，Swagger UI 和 Scalar 仅在本机 8088、8089 端口展示只读挂载的 `docs/openapi-v1.yaml`。关闭在线调试、Swagger 外部校验和 Scalar AI 入口。在 deploy/README.md 补充单独启动、更新及停止命令。未改动契约、后端和默认启动服务。
- **测试已完成**　默认、gateway、docs 和全部 profile 配置校验及 deploy/tests/up_test.sh 通过。实际启动和重建两个文档容器，HTTP 返回的 YAML 均与仓库文件逐字节一致。无头 Chrome 验证两站 6 个中文分组和 Swagger UI 的 53 个操作，页面加载无外部请求，未执行业务调用。

## 2026-12-23 · 3.3 授权签码、预会话和敏感操作审计复查

- **完成时间**　2026-12-23 11:31（北京时间）
- **授权与会话**　签发授权码时锁定并重读客户端白名单，回调已移除时本地拒绝。签码成功独立审计，保存浏览器设备类别供兑换创建会话。轮换沿用剩余 TTL，创建 SSO 在账号锁内复核预会话截止。令牌预检与审计统一按 MVC 路径匹配。
- **限流与审计**　改密按账号摘要观测重复 429 并合并告警。成功登录和确认记录已核实的租户，拒绝和限流记录稳定原因。更新 server/README.md。未修改网关或信任转发头，多来源代理的 IP 隔离在部署联调前验证。
- **测试结果**　修前副本复现 7 项失败及编码令牌路径缺少 OAuth 错误字段。修后 9 项应用与架构测试、55 项登录改密及授权集成测试通过。补充路径匹配修复后，5 项架构测试和 17 项 WebSasIT 通过，含编码路径拒绝、兑换与刷新。完整构建及独立审查见本轮记录。

## 2026-12-23 · 3.3 改密、SSO 确认与授权兑换修复（I5～I10）

- **完成时间**　2026-12-23 11:17（北京时间）
- **改密与 SSO**　按来源区分密码登录和已有 SSO 附带的预会话。计入改密额度及验旧密前复核有效身份，保留写保护和提交前的复核。已有 SSO 确认管理租户沿用原会话和绝对期限，拒绝已退出或到期的会话。未标识来源的旧预会话须重新发起授权。
- **授权与兑换**　授权业务拒绝独立审计，兑换在客户端锁内重读精确回调白名单。签名等待跨过订阅截止时回滚并返回 OAuth 错误。兑换和刷新以签发时的 JWT 整秒期限计算 expires_in，不延长授权。更新 server/README.md。
- **测试结果**　修前副本复现 12 个失败用例。修后 9 项应用及架构测试、42 项登录、改密和授权集成测试通过，包含真实数据库行锁等待、会话撤销和到期边界。全量验证和独立审查结果见本批审查记录。

## 2026-12-23 · 3.3 I2 令牌拒绝审计修复

- **完成时间**　2026-12-23 10:40（北京时间）
- **原因与变更**　原令牌端点在进入兑换或刷新逻辑前拒绝请求时没有审计。用旧补丁和同步点复现上次回归失败，客户端收到 401 时过滤器的 finally 尚未写库，放行后才新增一行。WebSasSecurity 在错误响应写出前复用独立事务审计，补记未被 WEB_EXCHANGE 或 REFRESH 覆盖的拒绝。使用固定动作 WEB_TOKEN、固定目标 oauth2_token 和稳定错误码，更新 server/README.md。
- **测试结果**　WebSasIT 新增和扩展 HTTP 回归，修前错误 Basic 用例收到响应后审计缺一条。修后 8 项 WebSasIT、4 项应用测试和 5 项架构测试通过。覆盖缺少和错误 Basic、非法表单与媒体类型、错误 PKCE、未知或跨客户端授权码、失权回滚、正常兑换、刷新及重放，收到响应后立即查库。此处记录定向验证结果，全量验证与独立复核见本次审查记录。

## 2026-12-23 · 3.3 未提交变更审查修复

- **完成时间**　2026-12-23 10:23（北京时间）
- **开发内容与变更**　三轮独立初审覆盖全部未提交变更，主控补查登录告警。新增 AuthFailureAudit，为登录、确认租户和改密补记控制器调用前的拒绝，沿用 SecurityAudit.recorded 避免重复。独立增量复核发现原始 URI 精确匹配遗漏编码路径后，使用与安全链一致的 MvcRequestMatcher 识别动作，补测三个端点的编码路径。WebSasSecurity 捕获非法媒体类型并返回既有 OAuth invalid_request / INVALID_REQUEST。新增 LoginAlerts 及 LOGIN 安全日志类型，对账号、IP 的摘要主体分别观察 5 分钟内 3 次 429，10 分钟合并重复告警，观测故障不覆盖原拒绝或修改失败额度。补充 WebLoginIT、WebSasIT、LoginAlertsIT，更新后端说明。
- **实现与未完成项**　修复登录入口前置拒绝审计、非法 Content-Type 响应和登录重复限流告警三项。I2（令牌端点前置认证拒绝漏审计）的本批修复在错误 Basic 凭证回归中仍失败，已按核验技能回滚该项自动改动及其新增失败用例，原始失败证据留在审查记录；需人工裁决，不能放行。未修改 plan.md、冻结契约、DDL 或原有测试断言。
- **测试结果**　原始快照 121 项常规、442 项集成和 18 项契约测试通过。修前三项回归失败，覆盖无正文拒绝、非法 Content-Type 和错误 Basic 审计；非法 Content-Type 实测经错误分派返回 401，未采纳静态审查最初推断的 500。修后定向验证曾因新增测试访问包私有方法编译失败，改为真实 HTTP Retry-After 校验；重跑 121 项常规通过，66 项集成中 65 项通过、I2 一项失败。回滚后首个版本的 121 项常规、451 项集成及 18 项契约测试通过。独立复核后新增编码路径回归在修正前失败（零审计），已完成该项唯一一轮定向修正并对新快照重新验证、复核；最终结果与门禁保存在 `/private/tmp/iam-review/iam-center-all-dd6bdeb85c15/`。未进行真实浏览器或外部 BFF 联调，整个 3.3 尚未签收。

## 2026-12-23 · 3.3 第 4 项 · SAS 授权、兑换与 Web 刷新

- **完成时间**　2026-12-23 10:03（北京时间）
- **开发内容与变更**　新增 WebSasSecurity、SasAuthorizationStore、SasCodeProvider、WebSasIT，注册 SAS 专用安全链，更新 IamApplicationTest 的开放端点预期。RefreshTokenStore 增加事务内授权前置校验回调，PortalFlowStore 支持给有效 SSO 附加短时授权预会话。更新 server/README.md。
- **实现功能**　开放 GET /oauth2/authorize、POST /oauth2/token。精确校验回调、Web 客户端与入口 scope，未认证进入 Portal 预会话，SSO 复用及管理门禁通过后由 SAS 签发授权码。绑定 sid、账号版本及适用 tenant_id，SAS 负责 Basic/PKCE，授权上下文经 JDBC 持久化。独立会话、授权码原子消费、ID Token/AT 持久化及最近业务租户写入同事务提交；RT 只进入独立摘要存储，不写 SAS。接入已有刷新/重放撤销 Provider，按冻结 OAuth 响应返回稳定 code。SAS JDBC 初始化延后到实际使用，账号版本按内部字符串保存，避免放宽反序列化白名单。
- **测试结果**　121 项常规测试、54 项登录/改密/SSO/退出/SAS 集成回归通过，零跳过。补充授权后成员失权与并发兑换后，5 项 SAS 集成测试再次通过。验证原 state、ID Token 的 nonce/sub/客户端受众、精确回调、PKCE、错误客户端密钥、双令牌、刷新重放、授权码重用、SAS 无 RT 明文、最近租户提交和拒绝时无会话/偏好写入。git diff --check 通过。Docker Desktop 恢复后已完成容器验证；尚未进行真实浏览器和外部 BFF 联调。
- **契约偏差**　未修改 plan.md、冻结 OpenAPI、接入规范或数据库结构。本项已实现并通过上述自动化验证，整个 3.3 模块尚未完成。
- **第 5 项前的设计缺口（待人工确认）**　OpenAPI 的 GET /api/iam/me 允许仅 Portal Cookie，却要求按“当前入口”返回平台空租户、可管理租户或当前产品候选；接口没有入口参数。冻结 iam_sso_session 仅绑定账号，不含 client_id、产品、scope 或当前租户，同一 SSO 可授权多个入口。现有短时 Portal 授权预会话可提供入口，但其期限只有 5 分钟，契约未规定 Cookie 上下文接口是否仅限这个阶段调用，也未规定预会话失效后如何选定入口。不能擅自按最新授权、最近租户或角色优先级推断。遵照执行规则中的设计缺陷暂停要求，暂不实现第 5 项及后续租户切换。需确认采用“Cookie 分支仅允许有效且已认证的授权预会话，无绑定时拒绝；业务 BFF 使用 AT”还是另行冻结长期、多入口上下文规则。

## 2026-12-23 · 3.3 第 3 项 · 本人自助与强制改密

- **完成时间**　2026-12-23 09:27（北京时间）
- **开发内容与变更**　AccountAccessService 新增本人旧密码改密，RefreshTokenStore 与 PortalSession 适配已认证 AT、SSO 和强制改密预会话。新增 PasswordController、PasswordIT，扩展专用安全链。PortalFlowStore 记录固定预会话截止时间并在读时校验，轮换不延长该截止；SSO 来源在锁行后重查到期。
- **实现功能**　旧密码沿用既有核验规则，新密码按账号类型校验。在写保护前及提交前复核来源、账号状态、版本和超级管理员限制，复用账号 guard、全量刷新会话/RT/SSO 撤销及 Outbox。密码哈希、清除待改密标记、账号版本递增同事务提交，保留微信绑定，成功清 Cookie 并要求重新登录。Cookie 写操作校验同源/CSRF；改密默认每账号每分钟 10 次请求。
- **测试结果**　121 项常规测试和初轮 50 项集成测试通过；新增 Bearer 改密用例并修正 SSO 锁后到期检查后，9 项改密和 32 项 SSO/退出集成回归通过，零跳过。覆盖强制改密与重登、跨租户全部会话撤销、微信绑定保留、旧密码空白兼容、非法新密码、预会话截止、超级管理员禁改、保护失败及并发仅一次提交。git diff --check 通过。
- **状态与偏差**　本子任务验证通过，顺序进入 SAS 授权与兑换。未改 plan.md 或冻结契约，无契约偏差。

## 2026-12-23 · 3.3 第 2 项 · 密码登录与授权预会话

- **完成时间**　2026-12-23 09:23（北京时间）
- **开发内容与变更**　新增 TenantAuthorizationFlow、PortalFlowStore、WebLoginService、WebLoginController、WebLoginSecurity 和 LoginFailures，注册专用安全链；PortalSession 抽取复用的 Cookie/CSRF 校验。实现登录和管理租户确认接口，授权参数与入口从已注册客户端校验，Redis 保存短时授权预会话并在认证后原子轮换标识。新增 WebAuthFixture、WebLoginIT。
- **实现功能**　业务仅手机号，管理支持用户名或手机号；实时核对账号、平台角色、有效租户管理员及业务订阅。业务优先有效最近租户，否则按 joined_at、tenant_id 排序并标记历史失效回退；登录阶段不写偏好。管理强制改密仅保留预会话，不创建 SSO；多候选租户管理确认时重查角色。失败按账号和来源 IP 独立计数，账号别名共用额度，成功不计数、不清失败，标识使用带密钥摘要。响应提供轮换 Cookie、CSRF 和 no-store，独立审计登录结果。
- **测试结果**　121 项常规测试、10 项新增登录集成测试、32 项 SSO/退出集成回归通过，零跳过。复核 TenantChoice 仅返回冻结的 tenant_id、tenant_name 后，10 项登录集成测试再次通过。覆盖手机号归一化、Cookie 轮换与旧凭证拒绝、角色、强制改密、租户确认失权、默认租户/回退、账号和 IP 失败额度、同源/CSRF、额外字段及非法回调/scope。git diff --check 通过。
- **范围与状态**　本项服务端预会话由测试直接建立；授权 HTTP 入口和浏览器页面接入仍在后续子任务，不签发授权码。无冻结契约偏差。依用户最新指令，当前子任务验证通过即顺序继续，原首项人工等待已解除。

## 2026-12-23 · 3.3 第 1 项 · Web SSO 会话基础

- **完成时间**　2026-12-23 09:13（北京时间）
- **开发内容与变更**　PortalSession 新增服务端 SSO 创建和授权页复用能力。Cookie 使用独立 32 字节随机值，仅持久化摘要，设置 __Host-iam、HttpOnly、Secure、SameSite=Lax、Path=/，不设 Domain。复用已有 iam_sso_session 及账号索引，无新增迁移。更新 server/README.md、PortalSessionTest，新增 PortalSessionIT。
- **实现功能**　创建与复用按既有账号状态键取事务锁，重核账号启停、版本和 guard；复用锁定 SSO 行后读取时钟，拒绝撤销及到期会话。空闲期限 8 小时、绝对期限 24 小时，续期不突破原绝对截止，时钟回退不倒退访问时间。返回会话绑定 CSRF 值供后续页面注入，写操作沿用同源与 CSRF 检查。已接通现有单会话退出和全账号撤销基础能力。
- **测试结果**　121 项常规测试、16 项新增 SSO 集成测试、16 项退出集成回归及 18 项契约测试通过，零跳过；git diff --check 通过。真实 PostgreSQL/Redis 容器验证摘要存储、Cookie 属性、双期限边界、时钟回退、停用、版本变化、保护态、全局撤销、无效 Cookie、CSRF 及并发账号状态锁。契约测试依赖在临时目录准备，未修改项目依赖。
- **执行顺序与状态**　依赖顺序为 SSO 基础 → 授权入口与密码登录 → 自助/强制改密 → SAS 授权兑换及刷新 → 本人上下文接口 → 租户切换 → Portal 页面接入与模块回归。本次仅完成首项，自动化验证通过，等待人工阶段验收；未开放登录或授权端点，未进行浏览器登录联调。plan.md、冻结契约和数据库结构未改动，无契约偏差。

## 2026-12-23 · V1 原型页面与功能清单

- **完成时间**　2026-12-23 08:32（北京时间）
- **开发内容与变更**　新增 docs/iam-v1-prototype.md 和同名 PDF，标注 13 个 IAM 页面或场景、4 个业务接入场景及原文位置。按本次确认，Outbox / Guard 运维页待确认，本轮不出图。
- **测试结果**　已逐页检查 4 页 PDF，核对 17 个编号及引用文件路径。仅文档变更，未运行业务测试。

## 2026-12-22 · 3.2 刷新时保留订阅自然到期原因

- **完成时间**　2026-12-22 17:29（北京时间）
- **开发内容与变更**　SessionAuthority 单独读取订阅截止时间，AccessTokenCustomizer 在刷新时区分订阅到期与会话失效。Rs256JwtEncoder 和 RefreshTokenStore 覆盖签名期间跨过截止时间的情况。Web、小程序和失败审计保留 PRODUCT_NOT_SUBSCRIBED，拒绝时回滚续期且不消费原 RT。更新 server/README.md。
- **测试结果**　修复前复现两端误报 SESSION_REVOKED 和签名期间到期抛出通用编码异常。新增 9 项刷新集成用例，覆盖到期前、到点、到期后、签名跨期、审计、回滚以及会话过期和重放优先级。121 项常规测试、78 项刷新、访问令牌、退出及密钥轮换集成测试和 18 项契约测试通过。验证到 Web Provider 和小程序刷新服务，3.3、3.4 的 HTTP 端点尚未接入。

## 2026-12-22 · 3.2 退出接口 Bearer 大小写决策

- **完成时间**　2026-12-22 16:45（北京时间）
- **人工裁决**　I12 按项目兼容性例外处理。两个退出接口沿用精确的 `Bearer ` 前缀，不兼容以小写 b 开头的方案名。使用 `bearer` 或 `bEaReR` 时返回 `401 INVALID_TOKEN`，不验签、不撤销会话，也不回退到 Portal Cookie。此决定仅适用于当前退出与全局退出。
- **变更与测试**　保留生产代码和冻结契约，更新 server/README.md，新增 LogoutControllerTest。6 项 MockMvc 用例覆盖拒绝与正常分流，后端 121 项常规测试全部通过。未重跑 Docker 集成测试，原有验证缺口仍在。

## 2026-12-22 · 3.2 Portal IPv6 来源与刷新查询失败审计

- **完成时间**　2026-12-22 16:23（北京时间）
- **开发内容与变更**　PortalSession 按浏览器格式压缩配置中的 IPv6 地址，保留同源、端口及 CSRF 检查。RefreshTokenStore 在首次查询令牌归属失败时独立记录匿名审计，返回 AUTH_STATE_UNAVAILABLE，不启动轮换。
- **测试结果**　修复前复现 3 项 IPv6 同源退出校验失败，修复后 11 项 PortalSessionTest 通过。新增查询超时单测验证错误码、一次审计及未轮换。合计 115 项常规测试、18 项契约测试和差异检查通过，Docker 集成验证仍受限，未放行。

## 2026-12-22 · 3.2 回源请求流式校验与缓存字段复核

- **完成时间**　2026-12-22 16:18（北京时间）
- **开发内容与变更**　AuthStateController 流式读取四个请求字段，限制嵌套、键名和字符串长度，保留合法空白、UTF-8 BOM 和缺少正文的错误码。AuthStateCache 按 PG 快照字段核对较高版本和较晚续期，避免含额外字段的无效缓存持续阻止回填。补充请求提前停读与五类缓存的回归用例。
- **测试结果**　109 项常规测试、18 项契约测试和差异检查通过。1 MiB 超长字段测试验证提前拒绝。Redis 与数据库集成用例已编译，仍受 Docker 验证环境限制，未放行。

## 2026-12-22 · 3.2 会话、回源和退出审查修复

- **完成时间**　2026-12-22 16:14（北京时间）
- **开发内容与变更**　回源补偿按状态键排序取锁，先锁会话再写 Outbox。带有效读标记的回源可修复损坏缓存，保留保护态、已撤销会话及合法的更新状态。内部接口共用 UTF-8 JSON 校验，退出错误固定返回 JSON，Portal 可信来源按浏览器规则处理主机和端口。轮换只延长空闲截止，补齐刷新前置拒绝审计，归档重放用例增加数据库时钟前提。更新后端说明及回归测试。
- **测试结果**　将新增的 17 项常规回归用例用于修复前的实现，复现 10 项断言失败和 2 项异常。修复后 103 项常规测试、18 项契约测试及差异检查通过。沙箱内无法启动 Docker，沙箱外执行审批超时。新增集成用例已编译，数据库并发、Redis 回填、真实 mTLS 和退出链路仍待容器验证，未放行。

## 2026-12-22 · 3.2 全局退出与模块回归

- **完成时间**　2026-12-22 15:56（北京时间）
- **开发内容与变更**　LogoutController、LogoutSecurity 接入 POST /api/auth/logout-all。PortalSession 与 RefreshTokenStore 在保护前和提交前复核来源，AccountAccessService 复用账号保护及批量撤销。版本递增、全部 sid、RT 和 SSO 撤销与 Outbox 同事务提交。AuthStateService 在复核拒绝时恢复保护，账号状态同步发布，多会话沿用 2.3 后台分批发布。更新 LogoutIT 和后端说明，未改计划、冻结契约及迁移。
- **测试结果**　修正跨租户测试数据中的非法编码后，14 项 LogoutIT 通过，覆盖跨端、跨租户产品、同源 Cookie、并发刷新、保护失败与补偿。后端 mvn -o -Pintegration clean verify 全量 86 项常规、380 项集成测试通过，零跳过。18 项契约测试和 git diff --check 通过。新增 40 项集成测试。尚未接入 3.3、3.4 的刷新 HTTP 端点，未进行真实登录、切换租户和 Portal/BFF 浏览器联调。

## 2026-12-22 · 3.2 当前会话退出与 Portal SSO 清理

- **完成时间**　2026-12-22 15:51（北京时间）
- **开发内容与变更**　LogoutSecurity 和 LogoutController 接入 POST /api/auth/logout。SessionAuthority 复用原签发查询，AccessTokenVerifier 保留 exp 供锁内复核。RefreshTokenStore 事务内核对整组撤销并提交 Outbox。PortalSession 校验来源、会话绑定 CSRF 和 SSO，单独清 Cookie。SessionDigest 共用高熵凭证摘要。更新后端说明。
- **测试结果**　首轮 5 项架构、45 项集成通过。抽取摘要与增加撤销读回后再跑 5 项架构和 27 项集成通过。LogoutIT 验证四类 AT、独立会话、CSRF、Cookie 属性、撤销与 Redis 故障。SSO 使用测试数据，未执行 Portal/BFF 浏览器联调。

## 2026-12-22 · 3.2 内部授权状态回源

- **完成时间**　2026-12-22 15:48（北京时间）
- **开发内容与变更**　AuthStateController、AuthStateLookup 复用 InternalMemberSecurity 的 mTLS、来源与审计，在可重复读事务合入五项状态和 guard。AuthStateCache、AuthStateService 共用读标记、Lua 与 TTL，Redis 故障登记 Outbox。每实例每登记服务独立限流，默认每分钟 120 次，可配置。抽取 SessionFixture，复用 MemberTls，更新说明。
- **测试结果**　修正测试导入并清理旧编译产物后 5 项架构、6 项 AuthStateLookupIT 通过。另有 11 项内部成员、20 项刷新回归、18 项契约测试通过。实测 mTLS、归属、保护与 TTL、限流。通过故障注入验证 Redis 不可用仍返回状态并能补偿，快照也失败时返回 503。

## 2026-12-22 · 3.2 RT 原子轮换与重放撤销

- **完成时间**　2026-12-22 15:45（北京时间）
- **开发内容与变更**　RefreshTokenRotationAuthenticationProvider 与 RefreshTokenStore 共用状态锁、实时授权检查和独立审计。刷新只延长空闲期，原子消费并保留历史哈希。重放在事务提交并尝试发布后报错。更新后端说明。
- **测试结果**　9 项常规、20 项 RefreshTokenIT 和 7 项 SessionStateIT 通过。验证并发仅一次签发、跨客户端隔离、历史哈希归档、四层版本、角色、保护和订阅到期、截止边界、重放撤销及审计。Web 与小程序的 HTTP 适配按计划留在 3.3 和 3.4。

## 2026-12-22 · 3.2 会话创建及首枚 Refresh Token

- **完成时间**　2026-12-22 15:43（北京时间）
- **开发内容与变更**　RefreshTokenStore 在状态锁内保存四类入口的适用版本、期限与设备分类，仅保存 32 字节随机 RT 的 SHA-256 摘要。SessionAccessTokens 复用 SAS 签发与授权复核，授权回调、会话和 Outbox 同事务，提交后发布。复用 SecurityAudit 设备分类并更新后端说明。
- **测试结果**　5 项架构、18 项 AccessTokenIT 通过。RefreshTokenIT 首轮测试数据重复使用客户端密钥，改为独立密钥后 6 项通过，覆盖四类入口、哈希、期限截断、保护态、旧版本与回滚。未接入登录端点。

## 2026-12-22 · 3.1 JWT RS256 签发、验签与 AC-13 回归

- **完成时间**　2026-12-22 15:28（北京时间）
- **开发内容与变更**　AccessTokenCustomizer 沿用 POC 的服务端授权上下文，核对会话、注册关系、角色、适用版本、保护记录和期限。Rs256JwtEncoder 锁定 ACTIVE，用 JWS 保留单元素 aud 数组。AccessTokenVerifier 复用管理端原始声明校验，AdminAccess 保留实时鉴权与越权审计。补充 AccessTokenIT、SasTokens、KeyRotationIT 和后端说明。未改计划、冻结契约及迁移。
- **测试结果**　后端离线 clean verify 全量 86 项常规、339 项集成测试通过，零跳过。18 项契约测试通过。随后补充双服务测试，5 项架构、9 项轮换集成测试通过。AC-13 在同一 JVM 内启动两个独立 Spring Boot 服务，实测 HTTP 公钥和管理端新旧令牌互验、定时退役，另以注入时钟验证 30 分钟边界。会话创建、刷新和登录流程留在 3.2～3.4。

## 2026-12-22 · 3.1 SAS 发现文档与 JWKS

- **完成时间**　2026-12-22 15:20（北京时间）
- **开发内容与变更**　DiscoverySecurity 注册仅匹配两个公开 GET 的 SAS 安全链，固定 IAM_ISSUER，收敛发现元数据。JwkKeyStore 提供只含公钥的 JWKSource。更新自动配置清单和 server/README.md。
- **测试结果**　IamApplicationTest 和架构测试 9 项、InfrastructureIT 和 KeyRotationIT 集成测试 13 项均通过。覆盖 Host 隔离、无 issuer 或密钥故障时 503、轮换公钥集合与字段白名单、退役排除及未开放路径。

## 2026-12-22 · 3.1 管理端在线轮换与退役

- **完成时间**　2026-12-22 15:18（北京时间）
- **开发内容与变更**　KeyController 和 AdminAuditRoute 接入 POST /api/admin/keys/rotate。KeyRotationService 复用平台会话锁、V3 密钥生成和独立审计，原子切换并复查密钥和 30 分钟窗口。JwkKeyStore 刷新时退役到期旧钥。更新 server/README.md。
- **测试结果**　首轮 6 项常规、49 项集成测试通过。增加过渡窗口读回检查后 5 项架构、5 项轮换测试通过，覆盖双实例共享 PostgreSQL、并发冲突、权限和审计、密文与时间篡改回滚、到期退役。

## 2026-12-22 · 3.1 持久化密钥加载与定时刷新

- **完成时间**　2026-12-22 15:15（北京时间）
- **开发内容与变更**　JwkKeyStore 按需核对有效集合并定时刷新，只有 ACTIVE 解密。SigningKeyVerifier 复用 V3 试签并校验公钥参数，CredentialProperties 统一校验外置随机凭证。更新 server/README.md。
- **测试结果**　6 项常规、67 项集成测试通过，覆盖 V2/V3 约束和回滚、错配密钥、错误 KEK、异常密文、公钥白名单与过渡窗口。迁移和冻结契约未改。

## 2026-12-22 · 2.8 已授权请求计数与乱序告警修复

- **完成时间**　2026-12-22 15:05（北京时间）
- **开发内容与变更**　管理过滤器在授权通过后复用审计路由，在参数绑定前计入密码重置和成员移除请求。非法重置目标只计操作者。订阅写入在识别 DISABLED 后先计数再验证路径。滚动告警按已见的最新事件时间计算窗口，保留每个目标的最新时间，避免迟到事件导致误报或漏报。同步更新 server/README.md。
- **测试结果**　AdminApiIT 和 SensitiveOperationsIT 新增 5 项集成回归，修复前均失败，修复后均通过。覆盖错误正文、响应协商、非法路径、429 独立审计、乱序去重和窗口淘汰。临时 Redis 7 使用部署 ACL 验证双维限流、自然到期、FORM 读隔离及乱序告警通过。

## 2026-12-22 · 2.8 租户产品订阅停用保护与模块回归

- **完成时间**　2026-12-22 14:46（北京时间）
- **开发内容与变更**　ProductController 对 DISABLED 请求按操作者限流，默认 10 分钟 5 次。SubscriptionService 复用写事务行锁判断 ACTIVE 转为 DISABLED，SensitiveOperations 统计实际停用的不同租户，10 分钟达到 3 个时告警。订阅沿用 SUBSCRIPTION_PUT 审计。更新 server/README.md。登录与微信绑定留至阶段 3，生产告警接入留至阶段 6。
- **测试结果**　定向 37 项常规、57 项集成测试通过。AdminApiIT 验证新建停用、重复停用、恢复、跨租户触发及 429 后版本、缓存、guard 和 Outbox 不变。后端 clean verify 全量 84 项常规、301 项集成测试通过，零跳过。18 项契约测试通过。另用临时 Redis 7 加载部署 ACL，验证两段 Lua、FORM 读隔离、限流与合并窗口自然到期。未修改计划、冻结契约、迁移或 ACL。

## 2026-12-22 · 2.8 成员移除保护

- **完成时间**　2026-12-22 14:42（北京时间）
- **开发内容与变更**　MemberController 在执行软删除前按租户和操作者限流。SensitiveOperations 默认每分钟 10 人，按租户合计 5 分钟内成功移除的不同成员，达到 20 人告警。server/README.md 补充参数。
- **测试结果**　37 项常规、59 项集成测试通过。AdminApiIT 验证同租户双管理员、同管理员跨租户、超限时版本与软删除状态不变、移除失败仅计请求。20 条实际移除均有时间和新版本。

## 2026-12-22 · 2.8 密码重置保护

- **完成时间**　2026-12-22 14:41（北京时间）
- **开发内容与变更**　AccountController 在独立审计内、重置凭证前调用 SensitiveOperations。默认 15 分钟每目标 3 次、每操作者 10 次，成功重置 5 个不同账号触发告警。server/README.md 说明限额、告警与异常处理。
- **测试结果**　37 项常规、62 项集成测试通过。AdminApiIT 验证鉴权拒绝不计数，双维超限及坏键时无凭证变更，429 响应和唯一审计的请求 ID 一致，重复目标不重复计入成功告警。

## 2026-12-22 · 2.8 脱敏告警与独立审计联动

- **完成时间**　2026-12-22 14:40（北京时间）
- **开发内容与变更**　SensitiveOperations 复用限流和请求 ID，在 Redis 滚动窗口统计不同事件。默认同一操作者同一操作 5 分钟内 3 次 429 触发告警，按操作、主体和规则合并 10 分钟。LogSanitizer 仅放行固定枚举、阈值、窗口秒数和请求 ID。告警故障不改变原响应。
- **测试结果**　8 项常规及 5 项集成测试通过。SensitiveOperationsIT、SecurityAuditIT 验证重复 429 逐次独立审计、日志脱敏、窗口边界、去重与合并、异常隔离和外层回滚。

## 2026-12-22 · 2.8 共享 Redis 限流

- **完成时间**　2026-12-22 14:38（北京时间）
- **开发内容与变更**　将 MemberReadAccess 的计数提取为 RedisRateLimiter，保留内部接口键和窗口。Lua 先校验计数器，再原子更新各维度，超限按最长剩余窗口向上取整返回 Retry-After，计数故障返回 503。
- **测试结果**　37 项常规和 14 项集成测试通过。RedisRateLimiterIT 验证并发 40 次仅放行 7 次、双维计数、窗口重开与坏键隔离。InternalMembersIT 原有 11 项全部通过。

## 2026-12-22 · 2.7 非法检索参数及路由错误响应

- **完成时间**　2026-12-22 14:29（北京时间）
- **开发内容与变更**　成员检索在参数绑定后检查 Tomcat 解析失败标记，拒绝因错误转义而丢失筛选或分页参数的请求。GlobalExceptionHandler 统一按安全链标记写出 UTF-8 JSON，覆盖控制器匹配前的错误，合并成员接口的 406 处理。未标记请求沿用原协商方式。
- **测试结果**　真实 TLS 请求复现错误转义返回默认列表、批量接口 415 正文编码错误。修复后 41 项常规测试、11 项成员接口及 42 项管理接口集成测试全部通过，包含合法百分号和非法转义的对照测试。

## 2026-12-22 · 2.7 内部成员接口 JSON 编码修复

- **完成时间**　2026-12-22 14:24（北京时间）
- **开发内容与变更**　成员检索和批量回填在查询前检查响应字符集，混合 Accept 有可用候选时固定返回 UTF-8 JSON，仅接受其他字符集时返回 406。批量回填严格按 UTF-8 流式解码，兼容 UTF-8 BOM，拒绝其他编码的正文或字符集声明。
- **测试结果**　真实 TLS 请求复现修复前的 401 空响应、非 UTF-8 响应和 UTF-16LE 正文被接受。修复后 9 项身份与架构测试、9 项成员集成测试全部通过，覆盖两端混合 Accept、406 错误正文及批量输入编码。

## 2026-12-22 · 2.7 历史成员批量回填及模块回归

- **完成时间**　2026-12-22 14:06（北京时间）
- **开发内容与变更**　InternalMemberController 接入 POST batch，严格读取 1～200 个不同账号 UUID，仅返回路径租户关系，包含停用和软删除成员。两接口共用四字段脱敏映射，InternalMemberSecurity 按接入规范统一校验小写带连字符 UUID。InternalMembersIT 覆盖同产品双租户、共享账号不同称呼、历史状态不变及批次边界。
- **测试结果**　隔离副本后端 clean verify 全量 84 项常规、286 项集成测试通过，零跳过。收紧 UUID 和补充 no-store 断言后，定向复验 12 项常规、9 项集成全部通过。冻结 OpenAPI 成员响应测试 2 项通过。未改 plan.md、冻结契约、数据库结构和公网网关。
- **边界**　AC-09、AC-10 已验证 IAM 侧。业务端个人权限、AC-19 调用前拦截及离职交接端到端验收仍按原计划在阶段 4、5 进行。

## 2026-12-22 · 2.7 有效成员检索

- **完成时间**　2026-12-22 14:03（北京时间）
- **开发内容与变更**　InternalMemberController 接入 GET 检索。路径租户由专用安全链解析，查询与计数仅含全局和本租户均有效的未移除成员。姓名按字面检索，数字仅匹配全号或末四位，成员称呼优先，响应限四字段，专用账号手机号返回 null。默认第 1 页、20 条，上限 100。
- **测试结果**　12 项常规、7 项集成、2 项 OpenAPI 成员响应测试通过。验证真实 TLS 请求、同租户和跨租户数据、停用和移除过滤、空页总数、非法分页、手机号片段拒绝、订阅拒绝及审计。未改动契约。

## 2026-12-22 · 2.7 内部成员访问校验、限流与审计

- **完成时间**　2026-12-22 14:01（北京时间）
- **开发内容与变更**　专用安全链校验服务与来源，按服务和操作独立原子计数，默认每分钟 120 次，可外部配置。MemberReadAccess 在只读可重复读事务内复核租户、产品、订阅窗口和保护记录，授权后才执行查询。SecurityAudit 复用独立事务写入 service_id、产品和请求上下文。未改动表结构或管理接口。
- **测试结果**　12 项常规、5 项集成通过。临时证书建立真实 TLS 连接，PostgreSQL 16、Redis 7 容器验证缺证书、非法租户格式、订阅和保护记录拒绝、429 和 Retry-After、计数失败拒绝、审计脱敏及回滚隔离。

## 2026-12-22 · 2.7 内部成员服务身份

- **完成时间**　2026-12-22 13:58（北京时间）
- **开发内容与变更**　MemberServiceIdentity 使用直连 TLS 证书、外置指纹登记及每张证书的来源白名单识别服务和唯一产品，拒绝缺证书、失效证书及冲突配置。server/README.md 说明内网 TLS 配置与轮换方式。未开放查询路由。
- **测试结果**　服务身份、应用上下文及架构共 12 项通过。无数据库写入。实际 TLS 连接与 HTTP 入口留在接入时验证。

## 2026-12-22 · 2.6 目标账号保护查询的异常分类

- **完成时间**　2026-12-22 13:46（北京时间）
- **开发内容与变更**　改名、解绑、启停、角色授撤和密码重置读取目标账号角色，判断是否受超级管理员保护。这些读取的依赖故障现在沿用授权查询的 503 处理。普通写入超时和提交结果未知仍返回 500。
- **测试结果**　模拟目标角色查询超时，修复前改名和启停均返回 500，修复后均返回 503，账号未改变、未新增保护记录，失败审计各一条。另验证普通更新超时保持 500。定向 37 项常规、84 项集成测试通过。

## 2026-12-22 · 2.6 两条建号路径统一加锁顺序

- **完成时间**　2026-12-22 13:42（北京时间）
- **开发内容与变更**　平台与租户成员建号在写入前，先按规范化手机号取 PostgreSQL 事务级锁，避免平台建号持有操作者锁等待手机号时与跨账号改名、成员建号形成三方循环等待。继续按原有唯一约束处理同号冲突，保留事务内权限和会话复核。
- **测试结果**　三个连接交错执行时，修正前平台建号返回 500。修正后成员建号及改名成功，平台建号返回 409 且无密码。同一操作者的双事务测试仍通过。定向 37 项常规、81 项集成测试通过。

## 2026-12-22 · 2.6 建号并发与授权锁超时复核

- **完成时间**　2026-12-22 13:37（北京时间）
- **开发内容与变更**　修正平台建号与成员建号并发争用同一手机号时的锁冲突。单独建号对操作者取共享锁，与成员建号兼容，仍阻止并发撤权。仅在授权读取阶段识别 PostgreSQL 锁等待超时，提交结果未知的处理保持不变。
- **测试结果**　新增两项回归在修正前均失败。修正后，兼任管理员并发建同一手机号时成员建号成功，平台建号返回 409 且不返回密码。独立事务持锁时授权查询超时返回 503，租户未改名。定向 37 项常规、80 项集成测试通过。

## 2026-12-22 · 2.6 账号写入撤权复核与授权依赖故障处理

- **完成时间**　2026-12-22 13:34（北京时间）
- **开发内容与变更**　按 D1～D6 裁决，平台建号、改名、解绑、启停、角色授撤和重置密码从认证身份获取操作者、会话和账号版本。写事务内按账号 ID 排序加锁，再锁定原会话并复核角色、账号状态、保护记录、版本及会话有效期。受保护写入在准备和变更时各校验一次。普通平台管理员禁止启停本人，包含重复启用。保留超管保护、成员建号和原有密码策略。
- **异常处理**　授权读取的连接故障、超时及事务启动失败返回 503。回滚失败时核对原始授权异常。提交结果不确定时返回 500，提示先核实状态。管理入口和事务内拒绝均保留 JSON 错误码与请求 ID。
- **测试结果**　定向 37 项常规测试、78 项集成测试全部通过。覆盖入口放行后撤权、建立保护后撤销会话及补偿、本人启停、隔离数据库连接关闭后回滚失败、提交确认丢失和混合 Accept。测试使用本机 PostgreSQL、Redis 测试容器与测试会话，未接入真实登录或 BFF。

## 2026-12-22 · 2.6 事务异常映射撤回与待裁决项

- **完成时间**　2026-12-22 12:00（北京时间）
- **开发内容与变更**　独立复核发现真实断连并伴随回滚失败时，原查询异常可能封装在 TransactionSystemException 的 applicationException 中。撤回本轮新增的 503 映射及其两项专属测试，保留响应字符集和拒绝审计修复。当前事务内授权复核的依赖故障仍可能返回 500。账号写入并发撤权也仍待裁决。
- **测试结果**　撤回前两项模拟查询故障测试通过，未实测真实断连叠加回滚失败。下方两条记录的 503 处理不再适用于当前版本。

## 2026-12-22 · 2.6 管理响应字符集兼容复核

- **完成时间**　2026-12-22 11:56（北京时间）
- **开发内容与变更**　AdminJson 按解析后的字符集校验管理响应，接受带引号的 UTF-8 和 UTF8 别名。固定 503 响应为 JSON，确保混合 Accept 下的授权复核异常仍能返回错误码。
- **测试结果**　新增两项组合回归，修复前分别返回 406 和错误响应写出失败，修复后 23 项 AdminApiIT 及 5 项架构测试通过。

## 2026-12-22 · 2.6 凭证响应与授权失败审计复核

- **完成时间**　2026-12-22 11:52（北京时间）
- **开发内容与变更**　管理端在返回 JSON 的操作执行前匹配 UTF-8 响应类型，固定写出 JSON，防止不可写字符集导致已提交的凭证丢失。拒绝的查询仅记录失败。管理控制器内事务启动、数据源不可用与查询超时按既有 AUTH_STATE_UNAVAILABLE 返回 503，保留业务错误分类。
- **测试结果**　新增 3 项回归，修复前验证不支持的字符集仍改变客户端密钥、406 查询误记成功、授权复核遇数据源故障返回 500。修复后 21 项 AdminApiIT 和 5 项架构测试通过，含混合 Accept 正常交付、事务回滚和审计去重。账号写入事务的并发撤权问题仍待裁决。

## 2026-12-22 · 2.6 管理端输入、凭证交付与审计修复

- **完成时间**　2026-12-22 11:36（北京时间）
- **开发内容与变更**　管理写入拒绝尾随 JSON、重复字段及无法以 UTF-8 保存的账号显示名。返回 JSON 的写操作在执行前匹配响应格式，避免提交后才发现无法交付凭证。按路由记录拒绝动作和安全目标，建租、建号和添加成员成功后记录实际资源 ID。审计按创建时间和 ID 正序分页，查询产生的新事件排在历史记录之后。
- **测试结果**　新增 7 项 AdminApiIT 回归，修前均失败，修后 18 项 AdminApiIT 与 5 项架构测试通过。产品更新审计按拒绝和成功各一条精确断言。
- **待裁决**　账号启停、建号、更名和解绑在过滤器放行后仍可能与操作者撤权交错。事务内复核所需的跨模块接口与授权变更未实施。

## 2026-12-22 · 2.6 公共管理端 API 全量验收

- **完成时间**　2026-12-22 11:26（北京时间）
- **开发内容与变更**　同步 server/README.md，补充 AdminApiIT 会话快照和停用账号占用派生用户名回归。按方法和路径核对 OpenAPI 管理操作 34 项，已接入 33 项（含原有 4 项运维接口），POST /api/admin/keys/rotate 归 3.1。未修改计划、冻结契约或数据库结构。
- **测试结果**　服务端 mvn -o -Pintegration clean verify 通过 80 项常规测试和 247 项集成测试（含 11 项 AdminApiIT），无失败或跳过。docs/tests 18 项契约测试和 git diff --check 通过。使用测试签名和会话，未执行真实登录、BFF 或前端复制端到端测试。

## 2026-12-22 · 2.6 签名密钥列表

- **完成时间**　2026-12-22 11:23（北京时间）
- **开发内容与变更**　KeyController 分页读取 kid、状态、激活与验证截止时间，查询不加载公私钥材料。轮换按计划归 3.1。
- **测试结果**　架构 5 项、AdminApiIT 9 项通过，验证响应仅含四字段、空页总数与审计员隔离。

## 2026-12-22 · 2.6 脱敏审计查询

- **完成时间**　2026-12-22 11:23（北京时间）
- **开发内容与变更**　AuditController 支持按租户、操作者、请求标识和动作过滤。限制审计员仅可查询审计，不返回 IP 和设备字段，仅展示已知错误码与恢复操作标识摘要。
- **测试结果**　架构 5 项、SecurityAuditIT 2 项、AdminApiIT 8 项通过，含审计员隔离、联合过滤、未知摘要隐藏和空页总数。

## 2026-12-22 · 2.6 客户端管理

- **完成时间**　2026-12-22 11:22（北京时间）
- **开发内容与变更**　ClientController 复用 ClientService 登记、查询、替换配置、启停与轮换，公开标识保持不变。
- **测试结果**　架构 5 项、ClientServiceIT 13 项、AdminApiIT 7 项、客户端契约 7 项通过。验证禁止指定凭证、WEB 密钥只在登记及轮换返回、小程序不发密钥。

## 2026-12-22 · 2.6 产品与订阅

- **完成时间**　2026-12-22 11:21（北京时间）
- **开发内容与变更**　ProductController 接入产品创建、列表、更新和租户订阅查询与写入，复用领域审计。ProductService、SubscriptionService 对齐响应字段，仅返回订阅数据。
- **测试结果**　架构 5 项、产品与订阅领域 7 项、AdminApiIT 6 项通过。验证永久订阅、越权、不可修改产品编码及审计不重复。

## 2026-12-22 · 2.6 本租户成员管理

- **完成时间**　2026-12-22 11:20（北京时间）
- **开发内容与变更**　MemberController 按认证租户分页查询，复用 MemberService 新建、复用、修改、软删除与恢复。Member 采用契约命名，恢复时省略密码。
- **测试结果**　架构 5 项、MemberServiceIT 10 项、AdminApiIT 5 项通过，验证越权、脱敏、称呼回退、恢复同一关系和版本递增。

## 2026-12-22 · 2.6 平台账号管理

- **完成时间**　2026-12-22 11:19（北京时间）
- **开发内容与变更**　AccountController 对接账号查询、创建、更名、启停、平台角色授撤、重置及外部身份查询解绑。AccountService 输出契约字段，重置结果排除发布状态。
- **测试结果**　修复 HTTP 测试暴露的字段命名问题。架构 5 项、AccountServiceIT 14 项、AdminApiIT 4 项通过，覆盖权限、凭证脱敏与版本递增。

## 2026-12-22 · 2.6 租户管理

- **完成时间**　2026-12-22 11:18（北京时间）
- **开发内容与变更**　TenantController 新增按编码或名称分页、更名与启停，AdminPage 保证总数和明细使用同一快照。更名拒绝编码字段，启停复用领域服务。
- **测试结果**　架构 5 项、AdminApiIT 3 项通过。验证空页总数、更名版本不变、重复启停及旧令牌失效。

## 2026-12-22 · 2.6 租户预查与创建

- **完成时间**　2026-12-22 11:17（北京时间）
- **开发内容与变更**　TenantController 复用 TenantCodeService、TenantService，严格校验请求字段，输出下划线命名及一次性凭证，接入独立审计。
- **测试结果**　架构 5 项、AdminApiIT 2 项、TenantServiceIT 20 项通过，验证预查不占号、冲突、并发回滚、强制改密与 no-store。

## 2026-12-22 · 2.6 公共鉴权

- **完成时间**　2026-12-22 11:16（北京时间）
- **开发内容与变更**　扩展原 Guard 专用链为 AdminSecurity 与 AdminAccess，按路径隔离平台、超管、审计员和本租户成员管理权限。单条 SQL 核对会话、账号、租户、成员版本及保护状态。SecurityAudit 标记已记录请求，过滤器补记失败。
- **测试结果**　架构 5 项、AdminApiIT 与 GuardOperationsIT 共 18 项通过，含跨租、状态与版本失效、角色及失败审计。

## 2026-12-22 · 2.5 分页锁冲突与回调原文复核

- **完成时间**　2026-12-22 10:54（北京时间）
- **开发内容与变更**　修正上一轮可重复读与共享锁在并发改名时引发的序列化失败。三个列表恢复原事务隔离级别，单条 SQL 同时返回总数和明细，超出末页时保留总数。WEB 登记及配置替换按 SAS 追加授权参数，拒绝路径或查询串会被改写的回调。
- **测试结果**　新增并发改名和回调改写两项回归，均已复现并修复。服务端 `mvn -o -Pintegration clean verify` 通过 80 项常规测试、236 项集成测试，无失败或跳过。docs/tests 18 项契约测试通过。

## 2026-12-22 · 2.5 客户端校验与并发分页修复

- **完成时间**　2026-12-22 10:49（北京时间）
- **开发内容与变更**　登记时拒绝 SAS 会替换的空白名称及非小写产品 UUID。登记和替换配置按 SAS 授权响应检查回调编码，管理端替换保留引导时的 HTTPS、主机、用户信息和端口限制。微信配置引用拒绝赋值行及含连续 32 位十六进制字符的值，防止误存明文。客户端、产品和订阅列表使用独立的可重复读事务模板，保证总数与明细来自同一快照。
- **测试结果**　新增 6 项 ClientServiceIT 修复前失败、修复后通过，包含并发登记与分页交错。服务端 `mvn -o -Pintegration clean verify` 通过 80 项常规测试、234 项集成测试，无失败或跳过。docs/tests 18 项契约测试通过。

## 2026-12-22 · 2.5 客户端管理

- **完成时间**　2026-12-22 10:21（北京时间）
- **开发内容与变更**　ClientService 按公开标识加锁，支持分页查询、启停、按原类型替换配置和 WEB 密钥轮换。列表不读哈希，轮换后保持标识和产品绑定。同步 server/README.md。
- **测试结果**　架构与标识 6 项、ClientServiceIT 6 项通过。覆盖 1000 字符边界、原标识命中、旧密钥失效、小程序禁止轮换及列表、日志和审计脱敏。HTTP 入口与真实 OAuth 兑换分别留到 2.6 和阶段 3。
- **2.5 全量回归**　服务端 `mvn -o -Pintegration clean verify` 通过 80 项常规测试和 228 项集成测试，无失败或跳过。docs/tests 的 18 项契约测试全部通过。

## 2026-12-22 · 2.5 业务客户端登记

- **完成时间**　2026-12-22 10:20（北京时间）
- **开发内容与变更**　ClientService 与 ClientConfiguration 复用 ClientIds、SAS 参数映射和仓库读回，同事务插入两表，公开标识冲突回滚重试。WEB 仅一次返回随机密钥，微信仅接 FORM，使用内部 grant 标记隔离标准 Web 路径。
- **测试结果**　架构和标识 6 项、ClientServiceIT 4 项、客户端 OpenAPI 契约 7 项通过。覆盖拒绝指定凭证、并发与注入冲突、回调校验、元数据失败回滚、密钥隔离。实际微信配置解析留在 3.4。

## 2026-12-22 · 2.5 租户订阅

- **完成时间**　2026-12-22 10:19（北京时间）
- **开发内容与变更**　SubscriptionService 提供分页与开通、停用、续期。校验 UTC 整秒及显式截止字段，按租户和产品独立保护，状态或窗口实质变更才升版。
- **测试结果**　架构 5 项、ProductServiceIT 与 SubscriptionServiceIT 各 3 项通过。覆盖 AC-03、永久及未来窗口、版本上限、重复 PUT、错误输入无保护残留。令牌消费阶段另验生效窗。

## 2026-12-22 · 2.5 产品目录

- **完成时间**　2026-12-22 10:17（北京时间）
- **开发内容与变更**　ProductService 实现平台创建、分页检索、更名及启停，无改码和删除入口。使用产品行锁、授权保护及二次集合复核，同步递增相关订阅版本，保留手动停用状态。
- **测试结果**　改用现有事务边界检查后，架构 5 项、ProductServiceIT 3 项、AuthStateIT 24 项通过。覆盖冲突、越权、批量启停、版本上限及 Redis 有效状态。

## 2026-12-22 · 2.5 独立事务审计

- **完成时间**　2026-12-22 10:16（北京时间）
- **开发内容与变更**　SecurityAudit 用 REQUIRES_NEW 独立写入安全事件，GuardSecurity 复用该服务。仅保留设备类别、业务错误码或恢复操作号，审计库异常记录错误，不覆盖原操作结果。
- **测试结果**　架构 5 项、SecurityAuditIT 2 项与 GuardOperationsIT 17 项通过。模拟重放审计可在外层回滚后保留，实际令牌重放检测留到阶段 3。

## 2026-12-22 · 2.4 最后一名管理员保护修复

- **完成时间**　2026-12-22 10:03（北京时间）
- **开发内容与变更**　成员降级、停用、移除和账号全局停用时，检查其他管理员的账号保护和当前租户成员保护。保护未解除的成员不能作为剩余管理员，避免租户暂时无人可管理。
- **测试结果**　新增集成测试修前复现自降级误放行，修后 MemberServiceIT 全部 10 项通过，覆盖全局停用、解除保护后重试及并发竞争。

## 2026-12-22 · 2.4 成员修改、软删除与管理员保护

- **完成时间**　2026-12-22 09:51（北京时间）
- **开发内容与变更**　MemberService.update 支持本租户称呼设置与清除、角色授撤和启停，remove 保留历史关系。权限或状态变化一次仅递增目标成员版本并受控发布，单改称呼不递增。按账号、租户顺序锁定后复核权限，禁止移除专用管理员并保护最后一名有效管理员。补充服务端 README。
- **测试结果**　服务端 mvn -o -Pintegration clean verify 通过 80 项常规测试、213 项集成测试，无失败或跳过。MemberServiceIT 共 9 项，覆盖跨租户隔离、版本上限、重加、并发降级、全局停用与降级竞争等。18 项契约测试通过。未执行 2.6 HTTP、登录令牌或前端凭证复制端到端测试。

## 2026-12-22 · 2.4 成员添加与重加

- **完成时间**　2026-12-22 09:48（北京时间）
- **开发内容与变更**　MemberService.add 核对会话租户及有效管理员，按规范手机号复用 PERSONAL。AccountService 共享个人建号 SQL，账号和关系原子提交，仅建号成功者获得独立初始密码。重复添加有效或停用关系返回 409。重加按 MEMBER 恢复原行，保留加入时间、清空移除时间、递增成员版本并受控发布。
- **测试结果**　5 项架构检查、MemberServiceIT 4 项和 AccountServiceIT 14 项通过。覆盖并发建号、越权、凭证、恢复与 Redis 一致性、成员写入失败回滚。未执行 HTTP 或客户端测试。

## 2026-12-22 · 2.4 租户管理

- **完成时间**　2026-12-22 09:45（北京时间）
- **开发内容与变更**　TenantService.rename 仅更正名称，保留编码和版本。setStatus 在受控保护前及写入前复核平台权限，启停发生变化时递增租户版本并同步 Redis。AccountAccessService.lockPlatformAdmin 允许调用方在二次校验拒绝时提交保护补偿。
- **测试结果**　5 项架构检查、TenantServiceIT 20 项与 AuthStateIT 24 项通过，覆盖启停、重复请求、版本上限、越权、缓存一致性与保护补偿。未测试 2.6 HTTP 入口。

## 2026-12-22 · 2.4 租户原子创建

- **完成时间**　2026-12-22 09:32（北京时间）
- **开发内容与变更**　新增 TenantService.create，在创建事务内锁定并复核平台管理员身份，校验租户名称，复用 TenantCodeService 归一化编码并复查编码及派生用户名。更新服务端 README。
- **功能范围**　同事务写入租户、专用管理员账号和管理员成员关系。独立生成 24 位随机密码，仅保存 bcrypt 哈希，首次登录须改密，提交成功后一次性返回凭证。任一写入失败全部回滚，编码或用户名占用（含停用和并发抢占）映射为 RESOURCE_CONFLICT（409）。HTTP 入口及会话校验留至 2.6。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 80 项常规测试、202 项集成测试，无失败或跳过。新增 18 项集成测试，覆盖权限、输入边界、凭证及落库状态、外层事务拒绝、两类并发唯一冲突和成员关系写入失败回滚。未执行 HTTP 端到端测试。

## 2026-12-22 · 微信手机号核验异常处理

- **完成时间**　2026-12-22 09:22（北京时间）
- **变更与功能**　微信稳定版令牌接口或手机号接口返回非法 Content-Type 时，WechatPhoneVerifyProvider 将 Spring 的 InvalidMediaTypeException 转为 AUTH_STATE_UNAVAILABLE，不透传上游异常。令牌响应异常时不再请求手机号。
- **测试结果**　新增两个模拟响应回归用例，修复前均复现异常。修复后 WechatPhoneVerifyProviderTest 全部 15 项通过，未进行微信真机联调。

## 2026-12-22 · 2.3 第 4 项（原编号）· 手机号核验策略

- **完成时间**　2026-12-22 09:18（北京时间）
- **开发内容与变更**　新增 PhoneVerifyProvider 策略接口和 WechatPhoneVerifyProvider 实现，更新服务端 README。V1 仅注册 WECHAT_PHONE_CODE，预留 SMS_CODE，未接入短信通道。
- **功能范围**　使用服务端提供的小程序配置获取微信稳定版令牌并核验手机号授权码，校验水印 AppID 和国内区号，返回标准化手机号。绑定凭证消费、客户端映射复核及已有账号匹配留至阶段 3.4。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 78 项常规测试和 184 项集成测试，无失败或跳过。新增 13 项模拟微信接口测试，覆盖成功、无效或已用授权码、水印不符、境外号码和上游异常等场景。未进行微信真机联调。

## 2026-12-22 · 2.3 第 3 项（原编号）· 平台核验后重置密码

- **完成时间**　2026-12-22 09:11（北京时间）
- **开发内容与变更**　新增 AccountAccessService.resetPassword，平台完成身份核验后调用。复核操作者权限和目标角色，禁止重置超级管理员或本人。按账号类型生成独立随机密码，仅保存哈希，提交后一次性返回凭证。同步服务端 README。
- **功能范围**　租户专用管理员、持有平台角色（含审计员）或具有 ACTIVE 租户管理员成员关系的账号须在 Web 改密，其他账号清除待改密标记。同步递增账号版本，撤销全部刷新会话、令牌及 Web SSO，保留微信绑定，复用保护与 Outbox 补偿。管理端 HTTP 接口、限流审计和本人改密分别留至阶段 2.6、2.8 和 3.3。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 65 项常规测试和 184 项集成测试，无失败或跳过。新增 4 项集成测试，覆盖密码替换、角色判断、会话撤销、绑定保留、权限拒绝和版本上限。

## 2026-12-21 · 授权状态二次校验拒绝自动补偿

- **完成时间**　2026-12-21 17:54（北京时间）
- **变更与功能**　AuthStateService 核验 guard 归属后，在保存点内复核业务条件。仅二次校验抛出 FORBIDDEN_ADMIN_SCOPE、ACCESS_DENIED 或 RESOURCE_CONFLICT 时回退至保存点，跳过业务写入，按权威行登记 Outbox。提交后恢复最新状态并向调用方返回原拒绝原因。同步服务端 README 和业务流程。
- **保护边界**　缺行的键保留 guard，不新增 Outbox，沿用超时受控恢复。保护归属异常、系统故障和写入异常不进入业务拒绝补偿。未改表结构、Redis 脚本或对外接口。
- **测试结果**　修复前 6 项回归用例失败。新增 8 项集成用例，覆盖两次校验间独立提交租户管理员降级、拒绝后多键恢复、保存点回退、Redis 故障补发与缺行恢复等。服务端 mvn -o -Pintegration clean verify 通过 65 项常规测试及 180 项集成测试，其中 AuthStateIT 24 项，无失败或跳过。

## 2026-12-21 · 超级管理员账号仅通过数据库维护

- **完成时间**　2026-12-21 17:33（北京时间）
- **决策**　取代此前允许超管应用内改密的规则。所有以超级管理员账号为管理对象的操作仅通过数据库进行，包括首次换密、后续改密和重置。保留 V3 引导的待换密标记，完成数据库换密后方可登录管理其他账号。禁止只清标记或引导至 Web 改密。
- **实现**　账号管理列表及计数排除超管，详情按未找到处理，绑定查询返回空列表。保留原有写入保护。更新 OpenAPI、业务流程、接入规范与服务端 README。后续接入改密或重置接口时须复核目标角色，超管返回 403 FORBIDDEN_ADMIN_SCOPE。
- **测试结果**　18 项契约测试、65 项常规测试和 172 项集成测试通过，无跳过。密码接口尚未实现，未执行其 HTTP 拒绝路径测试。

## 2026-12-21 · 超级管理员仅通过数据库创建

- **完成时间**　2026-12-21 17:29（北京时间）
- **决策与变更**　取代下方允许启用账号晋升的规则。超级管理员仅由数据库创建，首次部署沿用 V3 引导。应用内不支持晋升、降级或撤销超级管理员，已有超级管理员账号仍只允许改密。管理端仅可授撤 PLATFORM_ADMIN、PLATFORM_AUDITOR。
- **实现**　收窄账号服务可授予角色和 OpenAPI 请求枚举，查询响应保留 PLATFORM_SUPER_ADMIN。同步业务流程及服务端 README，更新账号保护测试并新增契约回归测试。
- **测试结果**　契约测试修复前复现超管可授予，修复后 18 项通过。服务端 mvn -o -Pintegration clean verify 通过 65 项常规测试和 172 项集成测试，均无跳过。

## 2026-12-21 · 超级管理员账号保护决策与实现

- **完成时间**　2026-12-21 17:22（北京时间）
- **规则与实现**　超级管理员账号只允许修改密码。对已持有 PLATFORM_SUPER_ADMIN 的目标账号，禁止本人或他人改名、变更绑定、启停、撤销或变更平台角色。当前账号服务覆盖改名、解绑、启停和角色写入，持账号行锁复核目标角色。保留为启用账号授予超级管理员的能力，避免停用账号晋升后无法启用。密码流程及后续新增入口需遵守此规则。
- **测试结果**　新增回归测试在修复前复现自撤权限，修复后 AccountServiceIT 全部 10 项通过，无跳过。

## 2026-12-21 · 2.3 账号启用与批量会话撤销修复

- **完成时间**　2026-12-21 17:17（北京时间）
- **变更与功能**　重新启用账号保留停用时的版本，包括版本已达上限的情况。多会话撤销在事务内登记全部 Outbox，由后台发布，避免请求逐条等待。补充版本边界与多会话补发测试，同步服务端 README。
- **测试结果**　修复前定向测试 2 项断言失败、1 项报错。修复后 AccountServiceIT 全部 9 项通过，无跳过。

## 2026-12-21 · 2.3 第 2 项（原编号）· 账号管理、平台角色与微信身份

- **完成时间**　2026-12-21 17:09（北京时间）
- **开发内容与变更**　新增账号领域服务，支持按手机号创建个人账号并在提交后一次性返回随机初始密码、脱敏分页查询、更正显示名、全局停用与启用。支持查询微信绑定摘要和核验归属后解绑，不提供账号删除。同步服务端 README。
- **权限与会话**　超级管理员可授撤平台角色，角色变更递增账号版本并撤销 IAM_ADMIN 会话。全局停用保护租户最后一名有效管理员，撤销目标账号全部刷新会话及 Web SSO。复用 guard、Redis 和 Outbox 同步账号及会话状态。管理端 HTTP 接口与会话鉴权留至阶段 2.6。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 65 项常规测试和 169 项集成测试，无跳过。新增 7 项账号集成测试，覆盖建号冲突、脱敏检索、解绑归属、角色权限、撤销范围、并发停用与保护状态。

## 2026-12-21 · 2.3 账号分级密码校验与首次引导

- **完成时间**　2026-12-21 16:58（北京时间）
- **开发内容与变更**　新增 AccountPasswordPolicy，按账号类型校验新密码的长度、字符白名单和类别数，提供独立生成 24 位随机密码的方法。账号编码器要求指定策略，旧密码核验保留原有 Unicode 与 72 字节边界。V3 首次引导使用 PLATFORM 规则，部署脚本新建配置时生成 32 位平台密码，不覆盖已有配置。已更新服务端 README。
- **实现范围**　已完成密码组件、引导和部署脚本。建号、改密、重置业务入口和一键复制界面待后续接入。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 65 项常规测试和 162 项集成测试，无跳过，含 14 项密码单测和 38 项引导集成测试。部署密码长度回归用例修复前失败，修复后 `sh deploy/tests/up_test.sh` 通过。

## 2026-12-21 · 同步账号密码策略到开发计划

- **完成时间**　2026-12-21 16:54（北京时间）
- **开发内容与变更**　按本次明确要求更新 `plan.md` §1.3、相关开发任务、回归用例及 AC-05、AC-14，统一分级密码校验、旧密码兼容和初始凭证一次性展示与复制要求。
- **测试状态**　仅更新计划，已核对策略表及任务状态。未修改代码，未执行功能测试。

## 2026-12-21 · 账号密码策略与初始凭证交付决策

- **完成时间**　2026-12-21 16:53（北京时间）
- **开发内容与变更**　确认按账号类型校验新密码，覆盖建号、首次引导、自助改密和重置。四类字符为 ASCII 大写字母、小写字母、数字和指定符号 `!@#$%^&*()-_=+`。禁止其他字符，包括空白、控制字符（含 U+0000）、中文和 Emoji。

| 账号类型 | 长度 | 最少字符类别 | 初始密码来源 | 首次登录强制改密 |
| --- | --- | --- | --- | --- |
| PERSONAL | 8～32 位 | 3 类 | 每个新账号独立生成强随机密码 | 否 |
| TENANT_ADMIN | 12～32 位 | 3 类 | 每个新账号独立生成强随机密码 | 是 |
| PLATFORM | 16～32 位 | 4 类 | 首次引导由环境变量配置 | 是 |

- **凭证交付**　新建个人账号或租户管理员后，事务提交成功才一次性展示初始凭证，提供“一键复制账号及密码”。按手机号复用或恢复已有个人账号时保留原密码，不返回密码，也不显示复制凭证按钮。
- **兼容与重置**　新密码策略不追溯校验已有密码。登录及自助改密时的旧密码核验沿用原有兼容规则。重置后是否强制改密仍按 `plan.md` §1.3 的目标账号管理角色判断。
- **实现与测试状态**　已记录规则并核对 `plan.md` §1.3、阶段 2.3、2.4 和成员复用要求。分级校验与复制功能待实现，未执行功能测试。

## 2026-12-21 · 2.3 第 1 项 · 账号密码编码器

- **完成时间**　2026-12-21 16:36（北京时间）
- **开发内容与变更**　在 identity 模块新增 AccountPasswordEncoder，使用独立随机盐生成与引导账号兼容的 bcrypt 哈希。编码与核验均拒绝空串、无效 Unicode 和超过 72 个 UTF-8 字节的密码，防止静默截断。同步服务端 README。
- **测试结果**　服务端 `mvn -o -Pintegration -Dit.test=BootstrapMigrationIT clean verify` 通过 55 项常规测试和 36 项引导迁移集成测试，无跳过。覆盖多字节边界、独立加盐、首尾空白、异常输入和引导账号密码核验。

## 2026-12-21 · 2.2 第 5 项 · 修正 Outbox 运维审计分类

- **完成时间**　2026-12-21 16:30（北京时间）
- **开发内容与变更**　鉴权前按 MVC 应用内路径区分 Outbox 和 guard，避免路径编码或部署上下文导致审计动作与目标表错记。新增两种路径下的拒绝请求审计回归测试。
- **测试结果**　编码路径用例修复前失败，修复后服务端 `mvn -o -Pintegration clean verify` 通过 51 项常规测试和 160 项集成测试，无跳过。

## 2026-12-21 · 2.2 第 5 项 · Outbox 指数退避与死信、积压告警

- **完成时间**　2026-12-21 16:24（北京时间）
- **开发内容与变更**　定时按到期时间逐条领取 Outbox，锁外重读并条件发布，按领取时间戳和操作号清理。补偿失败从 1 秒起指数退避，上限 300 秒，默认累计失败 12 次后保留为死信。新增积压量、死信数、最老记录年龄指标和脱敏 WARN。平台管理员可分页查询和按键重试，独立记录审计。同步服务端 README。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 51 项常规测试和 159 项集成测试，无跳过。覆盖真实调度、退避封顶、死信恢复、告警消退、Redis 脚本故障隔离、旧任务与异主保护、会话撤销 TTL 及管理接口审计。

## 2026-12-21 · 2.2 第 4 项 · guard 管理入口格式校验

- **完成时间**　2026-12-21 16:10（北京时间）
- **开发内容与变更**　按跨语言规范严格校验操作号和令牌中的 UUID 小写格式。查库前拒绝含空字符的 kid，返回 401 INVALID_TOKEN 并记录匿名失败审计。
- **测试结果**　修复前临时副本复现大写操作号返回 204 和非法 kid 返回 503。修复后 GuardOperationsIT 16 项通过，验证 400 保留保护、已签名非规范主体返回 401 和无效 kid 的失败审计。

## 2026-12-21 · 2.2 第 4 项 · 首次创建回滚后的 guard 恢复

- **完成时间**　2026-12-21 16:07（北京时间）
- **开发内容与变更**　按人工裁决新增 V6 迁移，创建 guard 时在同一条 SQL 中逐键记录权威行是否存在。仅在明确原本不存在、当前仍缺行且无 Outbox 时，原子撤销写入许可，移除同主保护或保持缺键，允许重新创建。旧记录保留未知前态，异常缺行继续拒绝。同步 DDL、流程和运维文档。
- **测试结果**　容器集成测试 GuardOperationsIT 14 项和 AuthStateIT 16 项通过，含首次订阅插入回滚、恢复重建、延迟写入、旧记录与异常缺行、补偿记录、正常缓存及异主保护。未对存量数据库执行迁移。

## 2026-12-21 · 2.2 第 4 项 · 平台拒绝审计与令牌错误分类

- **完成时间**　2026-12-21 15:49（北京时间）
- **开发内容与变更**　分开令牌身份校验和平台实时授权，账号保护、停用或会话撤销等拒绝路径保留已验签主体。无效受众、缺声明和零版本返回 401 INVALID_TOKEN，声明完整的业务或租户管理 AT 越权仍返回 403。授权成功后才写认证上下文。
- **测试结果**　修复前临时副本复现两项失败，修复后 `GuardOperationsIT` 12 项全部通过，覆盖失败审计、受众类型、过期时缺少 sid 和零版本。

## 2026-12-21 · 2.2 第 4 项 · 业务令牌越权审计

- **完成时间**　2026-12-21 15:46（北京时间）
- **开发内容与变更**　业务 AT 越权访问 guard 接口时，校验签名和业务声明后保留账号、租户供失败审计，仍拒绝平台访问。验签失败时不采信令牌中的身份。
- **测试结果**　已完成该模块集成测试。修复前临时副本复现越权审计缺失，修复后 `GuardOperationsIT` 10 项全部通过，包含有效业务令牌返回 403、替换验签公钥后返回 401 且不追加该身份的审计记录。

## 2026-12-21 · 2.2 第 4 项 · guard 恢复与管理接口审查修复

- **完成时间**　2026-12-21 15:44（北京时间）
- **开发内容与变更**　Redis 恢复使用独立标记，普通缺键回填读空时不再中断恢复。逐键恢复按状态键、租户和操作号独立事务审计，记录脱敏设备类别，租户管理令牌越权时保留已验签的身份。区分管理令牌到期、账号保护、会话撤销、账号停用和版本变化的错误码。
- **测试结果**　修复前临时副本复现 5 项回归用例失败。修复后服务端 `mvn -o -Pintegration clean verify` 通过 51 项常规测试和 146 项集成测试，无跳过。
- **待裁决**　首次创建订阅的业务事务回滚后无权威行，已在临时副本复现恢复 404、重建冲突。需决定如何记录创建前状态以区分原本不存在与数据异常缺失，当前仍保留保护记录。

## 2026-12-21 · 2.2 第 4 项 · guard 残留告警与平台恢复

- **完成时间**　2026-12-21 15:35（北京时间）
- **开发内容与变更**　补齐空键校验，沿用写 guard 前业务校验和变更前复核。V5 增加 recovering，恢复时在状态锁内核对操作归属和超时条件，锁外按数据库快照条件发布，撤销原操作的 Redis 写入许可。只清理匹配的 guard 与 Outbox，失败可重试，不重做业务变更。同步基线 DDL、业务流程与服务端 README。
- **运维接口**　默认每分钟采样，记录满 300 秒计入残留，提供 Micrometer 数量、最老年龄和脱敏 WARN。实现 GET /api/admin/auth-state/guards 与 POST /api/admin/auth-state/guards/recover，校验平台管理员 AT、当前角色、账号版本与会话并记录审计。需配置 IAM_ISSUER，未配置拒绝访问。
- **测试结果**　服务端 `mvn -o -Pintegration clean verify` 通过 51 项常规测试和 142 项集成测试，无跳过。新增 5 项覆盖超时指标与日志、回滚恢复、缺键、异主保护与较新版本、延迟保护写入、管理员权限及审计。

## 2026-12-21 · 2.2 第 3 项 · 归档前复核会话补偿记录

- **完成时间**　2026-12-21 15:25（北京时间）
- **开发内容与变更**　归档任务锁定候选会话后，在 READ COMMITTED 下用新语句批量排除取锁前刚提交的 Outbox 记录。删除 RT 哈希与归档会话共用复核后的名单。
- **测试结果**　双连接游标测试在修复前复现待补偿会话误删，修复后通过。服务端 `mvn -o -Pintegration clean verify` 通过 51 项常规测试和 137 项集成测试，无跳过。

## 2026-12-21 · 2.2 第 3 项 · 会话发布与缺键回填修复

- **完成时间**　2026-12-21 15:21（北京时间）
- **开发内容与变更**　会话发布使用 Redis 7 的 EXAT 和 EXPIRE LT 限制撤销期限，沿用部署 ACL。会话发布和授权回填在读库前登记 30 秒随机标记，撤销、保护或新读取使旧标记失效，防止丢键后写回过时的 ACTIVE。标记失效时放弃本次正常态写入。
- **测试结果**　新增撤销键、保护键丢失后的延迟写入测试。服务端 `mvn -o -Pintegration clean verify` 通过 51 项常规测试和 136 项集成测试，无跳过。使用部署 ACL 在 Redis 7.2.7 复现 TIME 被拒，修复后验证两态发布、撤销期限及业务账号隔离通过。

## 2026-12-21 · 2.2 第 3 项 · Redis TTL 与过期会话归档

- **完成时间**　2026-12-21 15:01（北京时间）
- **开发内容与变更**　按 sid 读取并发布会话状态，Redis 按绝对截止时间为 ACTIVE 加一小时缓冲，REVOKED 最多保留一小时且不超过绝对期限，TTL 非正时删除。拒绝旧 ACTIVE 覆盖已有撤销或续期状态。四类授权键缺失时在同一 SQL 快照核对 guard，按 7 天 TTL 仅填空键。生产代码无启动全表预热。内部回源 API 与登录、刷新、退出接入留在阶段 3。
- **归档策略**　新增 V4 迁移并同步基线 DDL、服务端 README。默认每实例每分钟最多归档 500 条已到空闲期限的刷新会话，跳过锁定行及待补偿会话。同事务保留生命周期摘要并删除原会话与所属 RT 哈希，摘要暂不自动清理。
- **测试结果**　`mvn -o -Pintegration clean verify` 通过 51 项常规测试和 134 项集成测试，无跳过。新增 5 项覆盖缺键回填与保护、会话 TTL、乱序发布、归档及活跃会话历史哈希保留。

## 2026-12-21 · 2.2 第 2 项 · 订阅时间窗

- **完成时间**　2026-12-21 14:33（北京时间）
- **开发内容与变更**　确认现有快照 SQL 已按 Unix 秒保留订阅起止时间，仅按产品和订阅状态合成 status。补充读方按左闭右开区间判断的注释，未改发布逻辑。加强永久订阅 JSON 断言，新增预约、已过期、订阅停用和产品停用四组用例，检查保护态字段及 TTL、发布后的完整快照。
- **测试结果**　`mvn -o -Pintegration -Dit.test=AuthStateIT clean verify` 通过 51 项常规测试及 14 项 AuthStateIT，无跳过。

## 2026-12-21 · 2.2 第 1 项 · 批量写入与校验保护记录

- **完成时间**　2026-12-21 14:29（北京时间）
- **开发内容与变更**　按去重后的键集合插入 guard，冲突时整个准备事务回滚。变更前按 operationId 统计归属，全部匹配后才执行业务回调，同事务集合写入 Outbox，保留冲突更新时重置重试信息的行为。
- **测试结果**　4 键回归用例中，提交前服务执行的 SQL 从 12 条降至 3 条（不含取锁及业务回调）。新增冲突回滚测试，确认未写 Redis、未残留新 guard，已有 guard 归属不变。定向验证通过 51 项常规测试、10 项 AuthStateIT，隔离副本的批量验证通过，1000 个订阅首尾发布间隔实测 255 ms。

## 2026-12-21 · 2.2 第 1 项 · 授权状态批量发布

- **完成时间**　2026-12-21 14:26（北京时间）
- **开发内容与变更**　提交后每批最多处理 256 个键，按类型集合查询快照，释放数据库连接后逐键执行 Redis 条件发布。按已排序数组顺序一次请求获取事务锁，批量清理本次操作发布成功的 Outbox 和 guard。快照缺失或 Redis 发布失败的键保留补偿记录。
- **测试结果**　新增混合成功、缺行和 Redis 失败的回归用例，修复前同类键读取 4 次，修复后读取 1 次、清理 2 条 SQL。定向验证通过 51 项常规测试和 9 项 AuthStateIT。另在隔离副本验证 10、100、1000 个订阅，1000 个订阅的首尾发布间隔由 1373 ms 降至 281 ms（本机单次测量）。

## 2026-12-21 · 2.2 第 1 项 · 授权状态细粒度事务锁与锁外 Redis IO

- **完成时间**　2026-12-21 14:04（北京时间）
- **开发内容与变更**　新增 AuthStateTransactions，按 state_key 去重、字典序获取 PostgreSQL 哈希事务锁，拒绝外层事务嵌套。AuthStateService 分段提交 guard 和业务变更，变更前复核归属及业务条件，业务写入与 Outbox 同事务。连接释放后执行 Redis BLOCKED 和提交后按 operationId 条件发布，发布失败保留待补偿记录。四类保护键正常发布暂取 7 天 TTL。未接入具体业务入口，未实现会话 TTL、恢复任务和重试告警。
- **测试结果**　首轮 `mvn -o -Pintegration verify` 通过 51 项常规测试及 121 项集成测试。补充异常处理和两项用例后，`mvn -o -Pintegration -Dit.test=AuthStateIT verify` 通过 51 项常规测试及 8 项状态同步集成测试，无跳过。覆盖同键互斥、异键并行、回滚释放、外层事务拒绝、Redis 调用前连接释放、四类键发布、保护归属变化与失败保留。

## 2026-12-21 · 引导回调地址兼容性校验

- **完成时间**　2026-12-21 13:49（北京时间）
- **开发内容与变更**　V3 注册管理客户端前按 SAS 授权响应的方式校验已编码地址。拒绝无法用于跳转的原始路径和查询参数，保留合法地址原文。补充 README 编码说明，未改迁移 SQL，已完成 V3 的库不会自动更改。
- **测试结果**　`mvn -o -Pintegration verify` 通过 51 项常规测试和 115 项集成测试，无跳过。新增两项验证中文路径、查询参数值内等号未编码时回滚，百分号编码后重试成功且白名单精确回读。`sh deploy/tests/up_test.sh` 通过。

## 2026-12-21 · 首次引导凭证生成与编码修复

- **完成时间**　2026-12-21 13:45（北京时间）
- **开发内容与变更**　本地启动脚本在私有临时文件中生成并校验凭证，完整写入后以硬链接创建 .env，失败可重试且不覆盖并发创建的文件。补充本地 Properties 编码和进程环境变量注入说明。V3 哈希前拒绝孤立 UTF-16 代理项，避免密码被静默替换。未修改迁移 SQL 或已有凭证。
- **测试结果**　`sh deploy/tests/up_test.sh` 和临时目录并发创建检查通过。`mvn -o -Pintegration verify` 通过 51 项常规测试及 113 项集成测试，无跳过。新增用例验证两类孤立代理项触发回滚，修正为合法字符后重试成功且原密码匹配。

## 2026-12-21 · 引导凭证按原始字符串读取

- **完成时间**　2026-12-21 11:48（北京时间）
- **开发内容与变更**　V3 迁移按 Spring 配置源优先级读取管理员密码、BFF 客户端密钥和 JWK KEK，管理端 BFF 共用同一读取逻辑。保留占位符字面值，避免解析异常带出明文，拒绝非字符串配置。更新首次引导说明，未修改迁移 SQL。
- **测试结果**　`mvn -o -Pintegration verify` 通过 51 项常规测试和 112 项集成测试，无跳过。新增 6 项测试，覆盖配置优先级、类型校验、BFF 原值读取、原始密码与落库哈希匹配、异常链脱敏及两项密钥含占位符时拒绝并回滚。

## 2026-12-21 · 管理客户端密钥、认证方式与 PKCE 回读校验

- **完成时间**　2026-12-21 11:09（北京时间）
- **开发内容与变更**　BootstrapMigration 在首次执行 V3 时回读管理客户端，核对密钥哈希和完整认证方式集合，确认强制启用 PKCE。任一校验失败即回滚，保留 V3 SQL 和校验和。
- **测试结果**　48 项常规测试和 30 项 BootstrapMigrationIT 集成测试全部通过，无跳过。新增触发器模拟清空或替换密钥、替换或追加认证方式及关闭 PKCE，确认失败后版本仍为 V2、四张引导表为空，移除触发器后重试成功并核对凭证和配置。

## 2026-12-21 · 引导密码 U+0085 全空白回归测试

- **完成时间**　2026-12-21 11:01（北京时间）
- **开发内容与变更**　BootstrapMigrationIT 新增纯 U+0085 和 U+0085 与普通空格交替组成的两组 16 码点密码。验证拒绝后迁移版本仍为 V2、四张引导表均为空，替换一个字符为 A 后重试成功且密码与落库哈希匹配。
- **测试结果**　48 项常规测试和 7 项 rejectsWhitespaceOnlyPassword 定向集成测试全部通过，无跳过。

## 2026-12-21 · 引导密码拒绝 Unicode 不换行空格组成的全空白输入

- **完成时间**　2026-12-21 10:55（北京时间）
- **开发内容与变更**　BootstrapMigration 联合使用 Character.isWhitespace 和 Character.isSpaceChar 判断全空白密码，覆盖 U+00A0、U+2007、U+202F 及其与普通空格的混合输入。更新错误提示，保留原密码及长度限制。已完成 V3 的数据库不受影响。
- **测试结果**　`mvn -o -Pintegration verify` 通过 48 项常规测试和 102 项集成测试，无跳过。新增 4 项回归用例，验证拒绝后回滚、加入非空白字符后重试成功且原始密码与哈希匹配。

## 2026-12-21 · V3 引导数据提交前校验

- **完成时间**　2026-12-21 10:38（北京时间）
- **开发内容与变更**　BootstrapMigration 在 V3 脚本执行后、事务提交前核对本次引导的管理客户端元数据、平台超管及 ACTIVE 签名密钥，每项必须恰好匹配一行，否则回滚。服务端 README 补充排查步骤。保留 V3 SQL 和校验和，已完成 V3 的数据库不会自动补查或补写。
- **测试结果**　`mvn -o -Pintegration verify` 通过 48 项常规测试和 98 项集成测试，无跳过。新增 3 项测试分别模拟三张表跳过插入，均验证迁移停在 V2、四张引导表无残留，移除触发器后重试成功且各表恰好一行。

## 2026-12-21 · 管理客户端回调白名单回读校验

- **完成时间**　2026-12-21 10:26（北京时间）
- **开发内容与变更**　V3 引导保存 iam-admin-web 后，在同一事务中通过 SAS 按内部 ID 回读。查不到客户端或回调地址集合与登记值不一致时，终止迁移并回滚。服务端 README 补充排查说明。已完成 V3 的数据库不受影响。
- **测试结果**　`mvn -o -Pintegration verify` 通过 48 项常规测试和 95 项集成测试，无跳过。新增两项测试模拟插入被忽略和白名单多出地址，均验证迁移停在 V2、四张引导表无残留，移除测试触发器后重试成功。

## 2026-12-21 · 引导密码按 Unicode 码点计数

- **完成时间**　2026-12-21 10:16（北京时间）
- **开发内容与变更**　BootstrapMigration 按 Unicode 码点校验首次引导密码的 16 字符下限，保留全空白检查和 72 个 UTF-8 字节上限。服务端 README 同步说明计数规则。已完成 V3 的数据库不受影响。
- **测试结果**　`mvn -o -Pintegration verify` 通过 48 项常规测试和 93 项集成测试，无跳过。新增 5 项覆盖 ASCII、Emoji、全空白和字节边界，验证拒绝后迁移停在 V2、四张引导表无残留，修正后重试成功且密码哈希匹配。

## 2026-12-21 · 管理端回调地址端口校验

- **完成时间**　2026-12-21 09:43（北京时间）
- **开发内容与变更**　BootstrapMigration 在注册管理端客户端前校验 HTTPS 回调端口，允许省略端口，显式端口限定为 1～65535。服务端 README 补充存量地址核对和修正步骤。已完成 V3 的数据库保持原值。
- **测试结果**　`mvn -o -Pintegration verify` 通过 48 项常规测试和 88 项集成测试，无跳过。新增 3 项验证端口 0、65536、99999 均使迁移停留在 V2，四张引导表无残留，改为省略端口、端口 1 或 65535 后重试成功且回调地址原样入库。

## 2026-12-21 · V3 首次签名密钥激活前校验

- **完成时间**　2026-12-21 09:32（北京时间）
- **开发内容与变更**　新增 SigningKeyVerifier。BootstrapMigration 在写入临时表前重新解析待入库的公钥 JSON，核对 kid，解密私钥密文并执行 RS256 试签验签。保持 V3 SQL 和密文格式不变。
- **实现范围**　首次引导校验失败时中止 V3 并回滚客户端注册。已完成 V3 的数据库不重复执行。
- **测试结果**　`mvn -o -Pintegration verify` 通过 48 项常规测试和 85 项集成测试，无跳过。新增 3 项覆盖公私钥不匹配、密文损坏和 kid 不一致，均验证迁移停留在 V2，客户端、元数据、账号及密钥表无残留。

## 2026-12-18 · 阶段 2.1 V3 系统引导完成

- **完成时间**　2026-12-18 16:09（北京时间）
- **开发内容与变更**　新增 `V3__seed_bootstrap_data.sql`、Flyway 回调 `BootstrapMigration` 和集成测试。更新后端 README、本地启动脚本及测试。新建 `.env` 时独立生成凭证，保留已有文件。核心表和支撑表的独立约束测试固定在 V2，避免与预置客户端和 ACTIVE 密钥冲突。
- **实现范围**　同一事务注册 `iam-admin-web` 机密客户端、创建首次强制改密的 `platform_admin` 超管并生成首把 RS256 签名密钥。密码与客户端密钥仅存 bcrypt 哈希，私钥由外置 KEK 加密。引导失败回滚，后续启动不重置凭证。
- **测试结果**　`mvn -o -Pintegration clean verify` 通过 48 项常规测试及 82 项集成测试，均无跳过。新增 3 项覆盖 SAS 回读、私钥解密及试签验签、缺配置、升级冲突回滚与重启保留凭证。`sh deploy/tests/up_test.sh` 通过。仅使用临时容器和测试目录，未迁移存量库或修改现有 `.env`。

## 2026-12-18 · 阶段 2.1 V2 支撑表迁移完成

- **完成时间**　2026-12-18 16:04（北京时间）
- **开发内容与变更**　新增 `V2__init_support_tables.sql`、`SupportMigrationIT`，更新后端 README。脚本与 `docs/iam-v1.sql` 的 V2 段逐行一致。
- **实现范围**　创建状态保护、补偿队列、审计日志、JWK 密钥和 SSO 会话 5 张表及索引。支持保护释放后重试、审计独立留存、单一活跃签名密钥和会话账号版本快照。
- **测试结果**　`mvn -o -Pintegration clean verify` 通过 48 项常规测试和 79 项集成测试，均无跳过。其中新增 23 项 PostgreSQL 16 集成测试。仅在临时容器验证，未迁移存量库。

## 2026-12-18 · 租户编码相关文档同步

- **完成时间**　2026-12-18 15:55（北京时间）
- **开发内容与变更**　按本次明确要求同步 `plan.md` 的创建流程、管理 API、表单、集成测试与 AC-14。更新需求、契约复核、接入验收、前后端 README 和开发指引，修正受影响的计划行号引用。
- **实现范围**　统一手填编码、预查不占号、创建时复查及冲突回滚的验收规则。本次仅修改文档，页面和 HTTP 接口接入状态不变。
- **验证结果**　已核对旧规则残留、计划引用和本地链接，`git diff --check` 通过。本次未重跑业务测试。

## 租户编码决策

- **完成时间**　2026-12-18 15:51（北京时间）
- **开发内容**　平台管理员创建租户时必填 `tenant_name` 和 `tenant_code`，与 `plan.md` 阶段 2.4 一致。系统仍生成 UUID、专用管理员用户名和初始密码。
- **规则**　前后端去掉编码首尾空白，限 2～20 位 ASCII 字母和数字，以字母开头，统一转小写。保留 `admin`、`system`、`platform`、`iam`、`root`。非法输入返回 400。编码全局唯一，创建后永久不可改，停用不释放。
- **创建流程**　只读预览 `{tenant_code}_admin`，失焦调用 `GET /api/admin/tenant-code-availability`。预查不占号。创建事务内复核编码和派生用户名，任一占用或对应唯一约束冲突均回滚并返回 409 RESOURCE_CONFLICT，提示管理员自行换码。
- **变更与实现范围**　更新需求、业务流程、接入指南、OpenAPI、文档引用及开发指引。落实管理端校验与预览函数、服务端归一化和 MyBatis 查重、PostgreSQL V1 空库基线约束。建租页面、预查 HTTP 入口、原子创建及冲突响应映射待业务阶段接入。未迁移存量库。
- **测试结果**　OpenAPI 规范校验、17 项契约测试、管理端 2 项测试、前端类型检查通过。`mvn -o -Pintegration verify` 通过 48 项常规测试和 56 项集成测试，覆盖保留编码、派生用户名冲突、事务内复查、停用不释放和并发抢占。尚未执行端到端建租测试。

## 2026-12-18 · 阶段 2.1 V1 核心表迁移完成

- **完成时间**　2026-12-18 15:20（北京时间）
- **开发内容**　补齐 `V1__init_core_tables.sql` 剩余 11 张表，完整脚本与 `docs/iam-v1.sql` 的 V1 建表段逐行一致。
- **变更内容**　新增成员、产品、订阅、最近租户、外部身份、SAS 三表、客户端元数据、刷新会话和刷新令牌及相应约束和索引。新增 `CoreMigrationIT`，更新后端说明。
- **实现范围**　空库初始化共 13 张核心表和 2 个共用域，支持按账号和产品记录最近租户、微信双向唯一绑定、会话版本快照和刷新令牌历史。V2 支撑表与 V3 引导数据另行实现。
- **测试结果**　`mvn -o -Pintegration clean verify` 通过，48 项常规测试与 46 项集成测试均无跳过。新增 19 项测试覆盖 PostgreSQL 16 约束和 SAS JDBC 读写。未对存量库执行迁移。

## 2026-12-18 · 阶段 2.1 V1 租户表 iam_tenant

- **完成时间**　2026-12-18 15:11（北京时间）
- **开发内容**　按 `docs/iam-v1.sql` 将租户表和编码保护触发器追加到 V1 空库基线。
- **变更内容**　更新 `V1__init_core_tables.sql` 和后端启动说明，新增 `TenantMigrationIT`。
- **实现范围**　租户编码唯一、格式受限且创建后不可修改。租户名称不可全为空白，更正名称时版本保持不变。新租户默认启用，版本为 1。
- **测试结果**　离线 Maven 完整验证通过，27 项容器集成测试全部通过，其中 11 项在 PostgreSQL 16 上验证租户表约束、默认值和触发器。

## 2026-12-18 · 阶段 2.1 V1 账号表 iam_account

- **完成时间**　2026-12-18 14:54（北京时间）
- **开发内容**　按 `docs/iam-v1.sql` 提取账号表及共用类型 `iam_version`、`iam_status`。
- **变更内容**　新增 Flyway 脚本 `V1__init_core_tables.sql` 和集成测试 `AccountMigrationIT`，更新后端启动说明。
- **实现范围**　建立 UUID 主键、用户名与手机号唯一约束、三类账号的登录标识与角色限制、状态和令牌版本默认值。其余核心表待实现。
- **测试结果**　离线 Maven 完整验证通过，16 项容器集成测试全部通过，其中 12 项在 PostgreSQL 16 上验证账号表默认值、唯一性与非法输入。

## 2026-12-18 · 阶段 1.4 测试基座与 CI

- **完成时间**　2026-12-18 14:43（北京时间）
- **开发内容**　提取 JUnit 5、Spring Boot Test 和 Testcontainers 集成测试基类，接入 GitHub Actions。
- **变更内容**　InfrastructureIT 复用 PostgreSQL 16、Redis 7 容器基类，增加依赖健康状态与 HTTP 200 断言。Failsafe 在未发现集成测试时失败，补充后端测试说明。
- **实现范围**　推送、拉取请求和手动触发时并行验证后端与前端双站，覆盖数据库迁移历史、Redis 读写、健康端点和受保护端点。
- **测试结果**　本地离线 Maven 完整验证通过，48 项常规测试和 4 项真实容器集成测试均无跳过。离线 npm ci、双站类型检查和生产构建通过。工作流 YAML 解析通过，尚未在 GitHub Actions 远端运行。

## 2026-12-18 · 阶段 1.3 前端双入口骨架

- **完成时间**　2026-12-18 14:26（北京时间）
- **开发内容**　初始化 Vue 3、TypeScript、Vite 和 npm 工作区，拆分 Portal 与 Admin。
- **变更内容**　新增独立构建配置、环境变量前缀及模板、共享导航布局、依赖锁文件和前端说明，更新部署说明与忽略规则。两站分别输出到现有网关挂载的 dist 目录。
- **实现范围**　Portal 预留登录、改密、管理选租户和授权回跳页面，Admin 预留平台管理与租户管理页面。业务登录不增加强制选租户步骤。实际认证和管理功能留待阶段 3.5 接入。
- **测试结果**　离线 npm ci、两站类型检查、生产构建及环境变量隔离检查通过。临时无头 Chrome 测试通过 10 个路由场景及导航、375px 宽度溢出检查。未联调网关和后端。

## 2026-12-18 · 阶段 1.2 容器与安全部署模板

- **完成时间**　2026-12-18 13:40（北京时间）
- **开发内容**　复用 PostgreSQL 16、Redis 7 和 FORM 只读 ACL，增加可选的 Nginx HTTPS 双入口和敏感配置模板。
- **变更内容**　Compose 新增 gateway 配置，分别挂载两站静态目录和外置证书。补充部署说明、KEK 文件路径、微信及内部服务凭证示例，修正 Git 忽略规则以保留空模板，新增 ACL 与网关测试。
- **实现范围**　Portal 代理认证及身份接口，管理站点仅代理管理 BFF，两站均隔离内部接口，访问日志排除查询参数。业务密钥读取与认证留待后续阶段。
- **测试结果**　默认及 gateway Compose 配置校验、启动脚本回归、本机 Redis 7.2.7 ACL 和 Nginx 1.27.4 HTTPS 测试通过。使用临时静态页和模拟后端，未启动完整容器栈或联调真实前端。

## 2026-12-18 · 阶段 1.1 统一时钟与领域包边界

- **完成时间**　2026-12-18 13:33（北京时间）
- **开发内容**　核对现有 UTC Clock Bean、裸调 now() 限制、领域无环和 common 独立规则，补充时钟推进测试与包依赖约束。
- **变更内容**　新增测试用 AdjustableClock 和 Spring 上下文测试，扩展 ArchUnit 检查系统时钟工厂、System.currentTimeMillis()、LocalDateTime.now(ZoneId) 及其他包对 admin 的反向依赖，更新后端说明。
- **实现范围**　验证默认 UTC 时钟唯一，测试时钟可替代默认注入并同步推进不同时区视图。实际令牌和订阅过期行为留待业务实现后验证。
- **测试结果**　`mvn -o clean verify` 全部 48 项通过，包含 5 项架构检查及 2 项时钟测试。未运行容器集成测试。

## 2026-12-18 · 阶段 1.1 客户端公开标识与 BFF 密钥配置

- **完成时间**　2026-12-18 13:31（北京时间）
- **开发内容**　增加 IAM 业务标识生成方法，固定管理端标识为 `iam-admin-web`。
- **变更内容**　新增管理端 BFF、业务 WEB BFF 和小程序三份独立配置模板，补充后端接入说明和测试。管理端 BFF 仅读取自己的外置密钥，小程序仅配置公开标识。
- **实现范围**　业务标识由 `cli_` 和去掉连字符的小写 UUID v4 组成。系统引导、登记入库、唯一冲突重试、密钥签发和轮换留待阶段 2。
- **测试结果**　`mvn -o clean verify` 通过全部 44 项测试。另已校验三份模板的变量名及空值，未运行容器集成测试。

## 2026-12-18 · Redis ACL 重建失败重试

- **完成时间**　2026-12-18 13:24（北京时间）
- **开发内容**　修复仅轮换业务只读密码或修改权限后，Redis 重建失败再执行可能跳过重建的问题。
- **变更内容**　启动脚本分别核对目标 ACL、磁盘文件和成功应用摘要，重建前清除旧摘要，通过健康检查后写入新摘要。补充 Git 忽略规则、部署说明和脚本回归测试。
- **实现范围**　摘要缺失、目标变化或磁盘文件不一致时强制重建 Redis，成功后配置未变则跳过强制重建。
- **测试结果**　修复前复现只读密码轮换失败后重试仅执行普通启动。修复后两个脚本通过 sh -n，sh deploy/tests/up_test.sh 覆盖重试、权限模板变化、健康检查失败、回滚、摘要缺失及重复启动。使用模拟 Docker 命令，未运行真实容器集成测试。

## 2026-12-18 · WEB 客户端响应回调白名单校验

- **完成时间**　2026-12-18 13:17（北京时间）
- **开发内容**　在 OpenAPI 的 Client WEB 分支为 redirect_uris 增加 minItems 和 uniqueItems。
- **变更内容**　补充注册及列表响应回归测试，同步业务流程规范和受影响的文档行号链接。
- **实现范围**　业务 WEB 客户端和 iam-admin-web 的回调白名单至少包含一个地址且不得重复，小程序仍允许空数组。未变更服务端逻辑。
- **测试结果**　修复前复现 6 个非法响应通过校验，修复后 docs/tests 全部 13 项契约测试通过。未执行服务端集成测试。

## 2026-12-18 · WEB 客户端响应产品归属校验

- **完成时间**　2026-12-18 13:08（北京时间）
- **开发内容**　在 OpenAPI 的 Client WEB 分支增加 oneOf，按客户端标识校验产品归属。
- **变更内容**　补充客户端列表四种组合的回归测试，同步契约复核说明和受影响的文档行号链接。
- **实现范围**　iam-admin-web 的 product_id 必须为 null，业务 WEB 客户端必须提供产品 UUID。未变更服务端逻辑。
- **测试结果**　修复前复现两种非法组合通过校验，修复后 docs/tests 全部 12 项契约测试通过。未执行服务端集成测试。

## 2026-12-18 · 客户端登记决策同步至实施计划

- **完成时间**　2026-12-18 13:00（北京时间）
- **开发内容**　按本次授权同步 plan.md 的客户端初始化、登记、管理界面和专项验收要求。
- **变更内容**　明确业务标识由 IAM 分配、管理端标识保留、WEB 密钥独立轮换以及小程序凭证边界，更新契约复核中的计划链接。
- **实现范围**　仅更新计划与文档，保留原有 21 项验收编号。
- **测试结果**　已核对注册决策、契约和计划行号链接，未改动代码或契约，未重跑业务测试。

## 2026-12-18 · 业务客户端标识由 IAM 分配

- **完成时间**　2026-12-18 12:57（北京时间）
- **开发内容**　修订 WEB 和 WECHAT_MINI 客户端登记契约，确保返回的标识可直接用于管理路径。
- **变更内容**　更新 [OpenAPI](docs/openapi-v1.yaml#L1301)、需求示例、业务流程、跨语言接入指南、契约复核及下方注册决策。保留管理路径、预置管理端和数据库结构。
- **实现范围**　契约拒绝自填标识和密钥，区分业务与预置标识，约束 WEB 登记及轮换的密钥格式。服务端注册功能待实现。
- **测试结果**　[新增 5 项客户端契约测试](docs/tests/test_client_registration.py)，全量 11 项通过。并发唯一性、冲突回滚、密钥存储及真实管理接口联调待服务端实现后验证。

## 2026-12-18 · IAM V1 业务流程与字段实现指南

- **完成时间**　2026-12-18 12:52（北京时间）
- **开发内容**　整理开户、登记、登录、微信绑定、租户切换、订阅取消、用户启停、会话撤销和业务鉴权。
- **变更内容**　新增[业务流程与字段实现指南](docs/iam-v1-business-flows.md)，关联 18 张表、52 个接口操作和 37 个响应及关联对象定义。标明工程建议与待确认边界。
- **实现范围**　提供候选租户查询、订阅请求示例、版本失效规则及联调步骤。仅文档交付，未修改业务代码和契约。
- **测试结果**　文档链接、表名、接口路径及请求字段索引核对通过，已有 6 项契约测试通过。未执行数据库迁移、真实 HTTP 或微信联调。

## 2026-12-18 · 刷新和主动切换的租户回退标志

- **完成时间**　2026-12-18 12:06（北京时间）
- **开发内容**　区分微信登录、绑定与刷新、主动切换的租户回退规则。
- **变更内容**　OpenAPI 新增 `BusinessSessionTokens`，用于 `refreshMini` 和 `switchTenant` 的成功响应。同步调整契约复核报告的行号链接，新增 `docs/tests/test_tenant_fallback.py`。
- **已实现功能**　刷新与主动切换的 `tenant_fallback` 必须为 false。微信登录和绑定仍允许 true 或 false，四个接口均要求返回该字段。
- **契约测试已完成**　全部 6 项测试及 OpenAPI 3.1 结构校验通过。未执行真实 HTTP 请求。

## 2026-12-18 · 有效成员检索响应状态约束

- **完成时间**　2026-12-18 12:01（北京时间）
- **开发内容**　按 AC-09 区分成员检索与历史回填的响应约束。
- **变更内容**　OpenAPI 新增 `ActiveMember` 并用于 `searchMembers`，更新契约复核报告第 10 项，新增 `docs/tests/test_member_responses.py`。
- **已实现功能**　检索响应仅接受 ACTIVE，批量回填仍接受 ACTIVE、DISABLED 和 REMOVED。两者均拒绝未知状态。
- **契约测试已完成**　全部 4 项测试及 OpenAPI 3.1 结构校验通过。未执行真实 HTTP 请求或数据库查询。

## 2026-12-18 · OAuth 客户端认证失败与刷新重放错误响应

- **完成时间**　2026-12-18 11:55（北京时间）
- **开发内容**　收紧 `POST /oauth2/token` 的错误响应契约。
- **变更内容**　更新 OpenAPI、跨语言接入规范与契约复核报告第 5 项，新增 `docs/tests/test_oauth_token_errors.py`。
- **已实现功能**　401 只允许 `invalid_client` 与 `INVALID_CREDENTIALS`。400 中 `REFRESH_REPLAY_DETECTED` 只能搭配 `invalid_grant`。小程序重放规则保持不变。
- **契约测试已完成**　修复前复现 7 个误放行组合，修复后回归测试及 OpenAPI 3.1 结构校验通过。另遍历 126 个组合，均符合本次约束。未执行真实 HTTP 请求。

## 2026-12-18 · 客户端登记响应按类型校验

- **完成时间**　2026-12-18 11:36（北京时间）
- **开发内容**　收紧业务客户端登记成功响应与客户端列表的字段约束。
- **变更内容**　在 `docs/openapi-v1.yaml` 的 `registerClient` 成功响应及公共 `Client` 模型中增加 `oneOf` 分支，同步契约复核报告第 9 项及文档链接。
- **已实现功能**　业务登记必须关联产品。WEB 登记必须返回非空白密钥，微信字段均为 null。WECHAT_MINI 禁止返回客户端密钥，必须提供产品、非空白 AppID 和密钥引用。列表兼容管理端产品为空。
- **契约测试已完成**　OpenAPI 3.1 结构和 YAML 重复键检查通过，486 次登记响应及 81 次列表响应校验均符合预期。未执行真实 HTTP 登记或密钥一次性展示测试。

## 2026-12-18 · 阶段 1.1 后端 common 公共组件

- **完成时间**　2026-12-18 11:10（北京时间）
- **开发内容**　在 `server/src/main/java/com/iam/common/` 实现业务接口错误响应、异常处理、输入归一化和日志脱敏。
- **变更内容**　新增 ApiError、ErrorCode、BusinessException、GlobalExceptionHandler、InputNormalizer、LogSanitizer 和 Logback 控制台配置，补充 MVC、输入边界及实际日志输出测试。
- **已实现功能**　成功直接返回契约对象、数组或 204。MVC 错误使用固定提示和服务端请求 ID，支持 409 绑定凭证及 429 Retry-After。未知异常兜底为 500 INTERNAL_ERROR，独立于 28 个稳定业务码。OAuth 协议响应仍交由 SAS 处理。用户名去首尾空白转小写并拒绝纯 11 位数字，租户编码严格校验小写格式，手机号去空白及可选 +86 前缀后校验 11 位数字。
- **日志策略**　Logback 控制台只保留级别、时间、调用位置、UUID、错误枚举和异常类型及首帧，隐藏应用与框架自由文本、异常消息和其他参数。独立 MVC 测试发现启动前异常原文泄露，改用首次加载即生效的 logback.xml 后复验通过。
- **测试已完成**　`mvn -f server/pom.xml -o clean verify` 41 项通过，无失败或跳过。逐项比对 OpenAPI 的 28 个错误码和 HTTP 状态一致，最终构建日志扫描未发现模拟凭证或异常原文。未运行容器集成测试。

## 2026-12-18 · Web 授权码兑换与刷新响应拆分

- **完成时间**　2026-12-18 10:50（北京时间）
- **变更内容**　[OpenAPI](docs/openapi-v1.yaml#L126) 保留 `POST /oauth2/token`，将 HTTP 200 响应拆分为 `AuthorizationCodeTokens` 和 `RefreshTokens`。同步[接入规范](docs/iam-cross-language-integration-guide.md#L59)和[复核报告第 5 项](docs/iam-v1-contract-review.md#L37)。
- **契约规则**　兑换必须返回 ID Token，刷新可省略。业务、平台管理、租户管理按原入口校验租户字段和可选的 scope。业务刷新必须沿用原租户且 `tenant_fallback=false`。未改请求、错误响应、小程序接口、DDL 或服务代码。
- **测试结果**　OpenAPI 3.1 结构及重复键检查通过。84 种字段组合在六种请求与入口场景下共 504 次校验符合预期，另拒绝 27 组非法字段。尚未进行真实 HTTP 兑换、刷新或 BFF 联调。

## 2026-12-18 · 授权保护态与 Web 切换复核

- **完成时间**　2026-12-18 10:41（北京时间）
- **变更内容**　按本次明确要求将 [计划 §4.1](plan.md#L356) 和相关读写流程与现行契约对齐。账号、租户、成员和订阅进入保护态时只写 `status=BLOCKED` 和 `operationId`，不设过期时间。业务端从 Redis 或回源响应读到保护态即返回 `503 AUTH_STATE_UNAVAILABLE`。
- **范围与决策**　更新[复核报告第 3、4 项](docs/iam-v1-contract-review.md#L23)。本期暂缓为 Web 切换租户增加独立的 BFF 身份认证，保留兑换、刷新和内部服务现有认证要求。仅更新文档，未改三份契约或服务代码。
- **测试结果**　OpenAPI 结构校验通过。以计划示例对照接入规范和 OpenAPI，五类状态共 49 组正反例均符合预期。另复现共用 Tokens 允许缺少 ID Token 与租户字段的问题，未拆分响应结构。未进行运行时联调。

## 2026-12-18 · 阶段 0.2 契约修订与验收补充

- **完成时间**　2026-12-18 10:05（北京时间）
- **开发内容**　依据复核反馈更新 [OpenAPI](docs/openapi-v1.yaml)、[接入规范](docs/iam-cross-language-integration-guide.md)、[物理 DDL](docs/iam-v1.sql) 和[复核报告](docs/iam-v1-contract-review.md)。按本次明确要求仅修改计划 2.3、2.5 的账号和产品操作范围，支持修改、停用和启用，不提供删除。成员软删除保留。
- **变更内容**　补齐账号全局停用时递增版本、撤销刷新会话与 SSO 及恢复后旧凭证仍失效的约定。修正字段说明和改密示例，统一公钥、手机号、名称、保留字、订阅期限和 SAS 存储边界。增加白名单读回一致性要求。第 7 节列明 21 项验收标准的预期。
- **业务规则**　打开切换入口时实时查询本人当前产品的候选，提交时再验。业务系统判断本地权限，缺少权限时数据接口返回 403，页面显示空状态并保留切换入口。个人账号无姓名时用脱敏手机号作展示名，不将手机号填入用户名。专用管理员仍随租户创建。
- **验证已完成**　OpenAPI 结构、五类状态 Schema 对照、错误码、116 组样例和 21 项验收编号覆盖检查通过。PostgreSQL 16 隔离事务建成 18 张表，验证正常边界及 38 组非法公钥、15 组非法输入的拒绝行为，已确认回滚。仅修改文档和 DDL 草案，未部署、未改服务代码，登录、签发、密钥轮换与跨端场景未联调。

## 2026-12-18 · 阶段 0.2 三份契约复核

- **完成时间**　2026-12-18 09:17（北京时间）
- **审核内容**　对照计划、需求 V1.4 和「客户端注册与业务登录决策」，核对 OpenAPI、跨语言接入规范及 PostgreSQL DDL，覆盖 21 项签收标准。
- **变更与结论**　新增[契约审核报告](docs/iam-v1-contract-review.md)，记录 3 项高优先级问题、7 项一致性问题及待明确边界。建议优先处理回调白名单读写失真、全局禁用的会话失效规则和 Web 切换的 BFF 身份校验。未改动三份契约、计划或需求，未实现业务功能。
- **验证已完成**　OpenAPI 3.1 结构、五类状态 Schema、错误码及边界样例核对完成。使用 SAS 1.4.8 默认映射器复现回调地址拆分。在 PostgreSQL 16 独立 schema 验证 18 张表、输入边界、公钥约束和 RT 轮换，已回滚并确认测试 schema 不存在。未执行接口、Redis 故障或跨端联调测试。

## 2026-12-17 · 阶段 0.2 三份核心契约冻结

- **完成时间**　2026-12-17 16:47（北京时间）
- **开发内容**　输出 [OpenAPI 3.1](docs/openapi-v1.yaml)、[IAM 跨语言接入规范](docs/iam-cross-language-integration-guide.md) 和 [PostgreSQL 16 物理 DDL 草案](docs/iam-v1.sql)。SAS、BFF 和跨语言接入决策合并记录在规范第 1 节。
- **变更内容**　覆盖 46 条路径、52 个操作、28 个稳定错误码和五类状态 Schema。业务端自动进入默认租户，同产品跨端共享偏好，仅租户管理保留多候选确认。沿用 POC 回源字段与刷新历史，按 SAS 1.4.8 随包结构适配 PostgreSQL，新增客户端元数据和最近租户表。
- **约定与边界**　内部服务采用 mTLS 加来源白名单，手机号按大陆 11 位标准化，分页默认 20、上限 100。DDL 供阶段 2 拆分 Flyway，未部署迁移，未改动运行时代码。
- **测试已完成**　OpenAPI 解析与规范验证通过，五类 JSON Schema 与接口定义一致，回源示例、缺字段、非法版本、绑定及切换多余字段等正反例通过，错误码覆盖计划基线。PostgreSQL 16 隔离事务成功创建 18 张表，验证微信双唯一、租户编码不可变、订阅期限、微信密钥引用、会话版本必填、单有效 RT 和消费轮换，已回滚。
- **待后续验证**　接口实现、SAS JDBC 读写、Redis 实际回源和跨端黑盒测试留待对应开发阶段。阶段 0.1 的 getPhoneNumber 实测结论不变，未核实剩余额度。

## 2026-12-17 · 阶段 0 小程序手机号接口核验

- **记录完成时间**　2026-12-17 16:35（北京时间）
- **核验结果**　小程序主体认证已完成，AppID 和 AppSecret 已配置。用户已通过 `iam_poc` 实际调用 `getPhoneNumber` 并验证成功，确认该小程序具备接口调用权限。
- **变更与测试范围**　仅更新核验记录。剩余调用额度尚未确认，IAM 首次绑定和再次登录仍待实现及联调。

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

## 2026-12-17 · 个人账号兼任管理角色

- **完成时间**　2026-12-17 14:30（北京时间）
- **需求变更**　更新需求文档 §4.1、§4.2 和 §13.1。日常用户统一使用 `PERSONAL`，按角色授权，复用原手机号和账号。补充跨租户权限隔离验收场景。平台专用账号仅用用户名、不加入租户列为建议。
- **实现与测试**　仅更新设计和验收标准。已核对角色与账号规则，`git diff --check` 通过。未实现或测试登录授权功能。

## 2026-12-17 · 阶段 1.2 PostgreSQL 和 Redis 的 Docker 管理

- **完成时间**　2026-12-17 13:35（北京时间）
- **开发内容**　使用 Docker Compose 独立管理项目的 PostgreSQL 16 与 Redis 7，保留本机已有服务。
- **变更内容**　新增根目录 `docker-compose.yml`、`deploy/up.sh`、PostgreSQL 角色初始化脚本、Redis ACL 模板和 Spring Boot `local` 配置。更新启动文档与 Git 忽略规则。
- **已实现功能**　两个服务仅监听本机 15432、16379 端口，使用独立命名卷、健康检查与自动重启。首次启动生成本地密码，数据库应用角色没有超级用户权限。Redis 开启 AOF，隔离 IAM 读写和 FORM 只读权限。
- **测试已完成**　Maven 打包和 5 项应用与架构测试通过。验证 Compose 配置、容器健康与重复启动，确认容器和密码保持不变。后端通过 local 配置连接实际容器，Flyway 初始化成功，健康检查为 UP。验证 FORM 账号可读 5 类状态键，拒绝跨产品读取、越权混合 MGET、写入、Lua 和管理命令，拒绝匿名访问。

## 2026-12-17 · 阶段 1.1 后端 Maven 工程初始化

- **完成时间**　2026-12-17 13:20（北京时间）
- **开发内容**　在 `server/` 创建 Java 21、Spring Boot 3.4.13 单模块 Maven 工程，按 `com.iam` 下的领域划分包，生成可执行 JAR。
- **变更内容**　新增 POM、应用入口、分包说明、环境变量配置、Flyway 迁移目录、UTC 时钟、ArchUnit 规则、应用及容器集成测试和启动说明。
- **已实现功能**　接入 Spring Authorization Server 1.4.8、MyBatis、PostgreSQL、Flyway、Spring Data Redis、Springdoc OpenAPI 3、Actuator 和 Micrometer。提供健康检查，保护文档和指标端点。当前仅在测试中注册 OAuth 客户端，尚未创建业务表。
- **测试已完成**　执行 `mvn -f server/pom.xml -o -Pintegration clean verify`，5 项应用与架构测试、3 项集成测试全部通过，无跳过。验证 OIDC 发现、OpenAPI、JVM 指标、分包与时钟规则，以及 PostgreSQL 16 上的 Flyway 历史表读取、Redis 7 读写和 HTTP 端点访问控制。
