# IAM Center 后端

使用 JDK 21 和 Maven 3.9 构建。Maven 命令在 `server/` 下执行。

## 构建与验证

```sh
mvn clean verify
mvn -Pintegration clean verify
```

第一条命令运行应用上下文、OIDC 发现、OpenAPI、指标和架构测试，生成可执行 JAR，无需外部服务。第二条命令额外通过 Testcontainers 启动 PostgreSQL 16 和 Redis 7，需要可用的 Docker。集成测试使用临时容器的连接信息。

新增容器集成测试时，在 `src/test/java` 下创建以 `IT` 结尾的测试类，继承 `com.iam.support.ContainerIntegrationTest`。每个测试 JVM 仅启动一组临时 PostgreSQL 和 Redis，退出时销毁。每个测试类重新创建随机端口的 Spring 应用，使用从 template0 创建的独立数据库及专属 Redis 逻辑库，同一类的方法共享数据。使用 JUnit 5 的 `@Test`，按需注入 `TestRestTemplate` 等 Spring Bean。无需启动 Compose。启用 `integration` 时，找不到集成测试或 Docker 不可用都会导致构建失败。

调试时可用 `mvn -Pintegration -Dtest=ArchitectureTest -Dit.test=ContainerIsolationIT,SecondContainerIsolationIT verify` 检验跨类隔离。完整验收仍执行全量验证。新建同一测试内的第二个应用实例时，须一并传递 `spring.data.redis.database` 和数据源连接信息。数据库工具从当前连接取库名。不要清空整个 Redis 实例或修改集群全局配置。需要验证这类操作时使用独立临时容器。

[GitHub Actions](../.github/workflows/ci.yml) 在推送、拉取请求或手动触发时并行执行后端完整验证和前端双站构建。`InfrastructureIT` 检查 Flyway 历史表、Redis 读写及两个健康指标，验证匿名访问 `/actuator/health` 返回 HTTP 200 且仅含 `{"status":"UP"}`，访问指标与 OpenAPI 则返回 401。

## 使用 Docker Compose 启动本地环境

先启动 Docker，在仓库根目录执行以下命令。首次启动需要 OpenSSL 生成随机凭证。已有旧版 `.env` 时，请先按下文「首次引导」补齐配置。

```sh
./deploy/up.sh
docker compose ps
cd server
mvn spring-boot:run -Dspring-boot.run.profiles=local
```

另开终端执行 `curl -fsS http://localhost:8080/actuator/health`。数据库和 Redis 正常时返回 `{"status":"UP"}`。

| 服务 | 本机地址 | 账号与用途 |
| --- | --- | --- |
| PostgreSQL 16 | `127.0.0.1:15432` | `iam` 拥有 `iam_center` 数据库，使用 `DB_PASSWORD`。管理账号 `postgres` 使用 `POSTGRES_PASSWORD` |
| Redis 7 | `127.0.0.1:16379` | `iam` 使用 `REDIS_PASSWORD`，可读写 `iam:*`。默认账号禁用 |
| Redis 业务只读账号 | 同上 | `form_auth_reader` 使用 `FORM_AUTH_READER_PASSWORD`，只允许对账户、租户、成员、FORM 订阅和会话状态键执行 `GET` / `MGET` |

脚本首次生成根目录的 `.env` 和 `deploy/redis/users.acl`。请保留 `.env`。PostgreSQL 仅在首次初始化数据卷时设置密码。已有数据库改密时需同步更新数据库角色和 `.env`。修改 `DB_PORT`、`REDIS_PORT`、Redis 账号密码或 ACL 模板后重新执行 `./deploy/up.sh`，再重启受影响的服务。

Redis 重建并通过健康检查后，脚本将 ACL 摘要写入 `deploy/redis/users.acl.applied.sha256`。摘要缺失或与目标不符时会强制重建 Redis，包括升级后首次运行和重建失败后重试。`.env`、生成的 ACL 和摘要均由 Git 忽略。

在仓库根目录管理服务。PostgreSQL 和 Redis 分别使用命名卷，Redis 已开启 AOF。以下命令保留数据。

```sh
docker compose logs --tail=50 postgres redis
docker compose stop
docker compose start --wait
docker compose down
```

`down` 移除容器后，可执行 `./deploy/up.sh` 重新创建。避免使用 `down -v`，它会一并删除数据卷。

## 使用外部数据库

使用已有 PostgreSQL 和 Redis 时，设置以下环境变量并运行 `mvn spring-boot:run`。数据库用户需有在目标 schema 建表的权限。

| 环境变量 | 默认值 |
| --- | --- |
| `DB_URL` | `jdbc:postgresql://localhost:5432/iam_center` |
| `DB_USERNAME` | `iam` |
| `DB_PASSWORD` | 空，按数据库认证要求设置 |
| `REDIS_HOST` / `REDIS_PORT` | `localhost` / `6379` |
| `REDIS_USERNAME` / `REDIS_PASSWORD` | 空，按 Redis ACL 设置 |

## 首次引导

首次应用 `V3__seed_bootstrap_data.sql` 时，通过 Spring Boot 启动 Flyway。回调 `BootstrapMigration` 与 SQL 共用事务，直接执行 SQL 缺少回调准备的临时表。引导创建无手机号的平台超管 `platform_admin`（首次使用前由运维在数据库换密）、无产品的机密客户端 `iam-admin-web` 及一把 ACTIVE RS256 签名密钥。已有超管、同名账号、同标识客户端或 ACTIVE 密钥会导致迁移失败并回滚，请核实存量数据后再重试。

新版 `./deploy/up.sh` 仅在新建根目录 `.env` 时生成以下配置。外部部署或旧版 `.env` 需分别提供，已有值请保留。

**本地补填凭证**　`local` 按 Java Properties 格式读取 `.env`，使用 UTF-8 解码并处理反斜杠转义和前导空白。请在该文件中使用下方命令独立生成的 ASCII 凭证，直接写成 `变量名=值`，不加引号。若旧版 `.env` 尚未用于首次引导且密码不符合新规则，请只更新引导密码。已完成 V3 的数据库不会重新读取引导密码。

| 配置 | 用途 |
| --- | --- |
| `IAM_BOOTSTRAP_ADMIN_PASSWORD` | 首次引导密码，16～32 位，必须包含英文大写、小写、数字及指定符号（见下方账号密码规则）。引导成功后从启动配置移除，首次使用前在数据库换密 |
| `IAM_ADMIN_BFF_CLIENT_SECRET` | 管理端 BFF 持续使用的密钥 |
| `IAM_JWK_KEK` | 签名私钥加密密钥，须安全备份，丢失后无法恢复私钥 |
| `IAM_WECHAT_KEK` | 微信登记与共享凭据加密主密钥（版本 1），所有实例一致，须独立安全备份 |
| `IAM_ISSUER` | 本地认证网关为 `https://auth.iam.test:8443`。旧版根目录 `.env` 需补充此项并重启后端，否则管理端会话和 OIDC 发现接口会返回 503 |
| `IAM_ADMIN_BFF_REDIRECT_URI` | 单个 HTTPS 回调地址，可省略端口，显式端口范围为 1～65535。本地为 `https://admin.iam.test:8443/bff/admin/callback` |

前四项凭证按 Spring 配置源的优先级读取原始字符串，应用不会展开其中的 `${...}`。请直接提供凭证值，使用 YAML 时将纯数字等可能被识别为其他类型的值用引号包裹。通过 Shell 或 Compose 注入密码时，也要避免部署工具提前展开其中的美元符号。

前四项请分别独立生成。引导密码可用 `openssl rand -base64 21 | tr '/+' '_-' | sed 's/^/Aa1_/'` 生成。BFF 密钥与 KEK 使用 32 字节随机值的无填充 Base64URL 编码，可每次执行一次 `openssl rand -base64 32 | tr '/+' '_-' | tr -d '='`。账号密码与 Web 客户端密钥仅保存带 `{bcrypt}` 前缀的哈希。私钥采用 AES-256-GCM 加密 PKCS#8，AAD 为 UTF-8 编码的 kid，依次存放 12 字节 nonce、密文、16 字节认证标签。再次启动不会重置账号、客户端或签名密钥，修改配置不会轮换数据库中的凭证。

所有实例运行期间须保留相同的 `IAM_JWK_KEK`。密钥按需加载并每 30 秒刷新（`iam.jwk.refresh-delay`）。取用时核对数据库有效集合，只解密 ACTIVE，VERIFY_ONLY 只读未过期公钥。引用、密文、公钥或试签异常时拒绝加载，不生成临时密钥。

V3 保存管理客户端后，会在同一事务中通过 SAS 按内部 ID 读回客户端。若查不到客户端，或回调白名单与配置的单个地址不完全一致，迁移会回滚。遇到此类错误，请检查数据库触发器和 SAS 的读写映射。

V3 脚本执行后、事务提交前，回调会核对本次引导的管理客户端元数据、平台超管和签名密钥。每项必须恰好匹配一行，否则整个事务回滚。若出现“V3 引导校验失败”，请根据报错中的表名检查是否有触发器跳过或修改了写入，排除原因后重启重试。已完成 V3 的数据库不会自动补查或补写。

管理端回调地址须能由 SAS 直接用于授权响应。请将非 ASCII 路径按 UTF-8 做百分号编码，查询参数值中的等号写成 `%3D`。BFF 请求时使用与登记值完全相同的回调地址。若地址校验导致 V3 失败，修正环境变量后重新启动即可重试。已完成 V3 的数据库不会自动更新回调地址。可执行以下查询核对已注册地址。

```sql
SELECT redirect_uris FROM oauth2_registered_client WHERE client_id = 'iam-admin-web';
```

若地址有误，先确认管理端 BFF 实际使用的完整 HTTPS 回调地址，再在事务中仅更新该客户端的 `redirect_uris`，核对影响行数为 1 和新地址后提交。同步修正部署配置并验证管理端登录。无需重跑 V3。

## OAuth 客户端配置

> **2026-12-23 客户端契约变更**　服务端和 [OpenAPI](../docs/openapi-v1.yaml) 已移除客户端独立启停接口，登记及列表不再返回 `Client.status`。应用启动时由 [Flyway V7](src/main/resources/db/migration/V7__drop_client_status.sql) 删除 `iam_client_metadata.status`，保留 V1～V6 及 V3 引导校验。升级时先停止依赖旧列的实例。项目处于初始开发阶段，无需单独处理关联会话，也无需手工执行[空库基线](../docs/iam-v1.sql)。

按使用方选择 [配置模板](../deploy/clients/)，分别注入对应进程。模板中的空值需要在部署时填写，禁止将填好的密钥提交到仓库或传给前端构建工具。

| 使用方 | 公开标识 | 服务端密钥 |
| --- | --- | --- |
| [管理端 BFF](../deploy/clients/admin-bff/.env.example) | 代码固定为 `iam-admin-web`，仅系统引导器可预置 | `IAM_ADMIN_BFF_CLIENT_SECRET`，本地由启动脚本首次生成 |
| [业务 WEB BFF](../deploy/clients/web-bff/.env.example) | `IAM_CLIENT_ID` | `IAM_BFF_CLIENT_SECRET`，仅注入该业务的 BFF |
| [微信小程序](../deploy/clients/mini/.env.example) | `IAM_CLIENT_ID` | 不签发 IAM 客户端密钥，微信 AppSecret 仅由 IAM 按需解密 |

业务登记请求不得指定 `client_id` 或 `client_secret`。每个客户端分别使用 IAM 返回的 `client.client_id`。替换配置和轮换密钥时保留原标识。业务 WEB 的 `client_secret` 仅在登记或轮换成功时展示一次，轮换后更新对应 BFF 的密钥。

业务登记、分页查询、配置替换及密钥轮换由 `ClientService` 提供，公共 HTTP 入口为 `/api/admin/clients`。WEB 回调地址按 SAS 格式拼接后最多 1000 字符，拒绝原始逗号并校验读回集合。所有业务产品均可登记小程序，登记及替换时通过 HTTPS 提交只写的 wechat_app_secret，禁止记录请求体。V3 完成后管理端读取缺失的 BFF 密钥时会报错。

全局停用产品使用 `PATCH /api/admin/products/{product_id}`，影响所有租户的该产品。停用单个租户的订阅使用 `PUT /api/admin/tenants/{tenant_id}/subscriptions/{product_id}`，仅影响指定租户的该产品。两种操作均覆盖 Web 和小程序。`iam-admin-web` 无业务产品，仍按平台或租户管理角色授权。

## 工程约定

- 入口是 `com.iam.IamApplication`。各领域职责见对应的 `package-info.java`。业务代码通过构造器注入 UTC `Clock`。
- 读取当前时间使用 `Instant.now(clock)` 或 `LocalDateTime.now(clock)`。仅 `ClockConfiguration` 创建系统时钟。测试可将 `com.iam.support.AdjustableClock` 注册为首选 Bean，通过 `advance(Duration)` 推进时间，示例见 `ClockConfigurationTest`。每个测试应从独立的初始时间开始。
- ArchUnit 检查顶层领域包之间无循环依赖，`common` 不依赖其他领域，其他领域不反向依赖 `admin` 管理入口。
- MyBatis 自动扫描 `com.iam` 下带 `@Mapper` 的接口。Flyway 在启动时扫描 `src/main/resources/db/migration/`。`V1__init_core_tables.sql` 用于空库初始化，创建 2 个共用域和 13 张核心表，覆盖账号、租户、成员、产品、订阅、最近租户、外部身份、SAS 授权、客户端配置和刷新会话及令牌。`V2__init_support_tables.sql` 创建状态保护、补偿队列、审计日志、JWK 密钥和 SSO 会话 5 张支撑表。已应用的迁移应保持不变，后续变更使用新版本脚本。
- 默认配置保护 `/v3/api-docs`、`/swagger-ui.html` 和 `/actuator/metrics`。`IamApplicationTest` 使用模拟认证验证文档与指标。
- 通过环境变量 `IAM_ISSUER` 设置固定的对外 HTTPS 签发方，例如本地网关 `https://auth.iam.test:8443`。SAS 公开 `GET /.well-known/openid-configuration` 和 `GET /.well-known/jwks.json`。发现文档中的 URL 由签发方生成，不采信请求 Host。缺失配置时两个端点均返回 503，密钥加载异常时 JWKS 返回 503。授权和兑换流程在阶段 3.3 接入。

### 控制台日志脱敏

`logback.xml` 从启动时就通过 `%safeEvent` 输出格式化消息和异常堆栈，包括 `Caused by` 与 `Suppressed`。保留 `%nopex`，避免 Logback 再追加一份未脱敏的异常。告警继续使用原有固定字段。

密码、授权码、令牌、票据、微信凭证、主密钥等敏感字段值会替换为 `[REDACTED]`，手机号隐藏中间四位。Cookie、Authorization、SQL 绑定参数和数据库报错中的失败行可能包含多个无标签的值，整段隐藏。排障时可按请求 ID 查找异常并查看最内层原因。

文本规则不能可靠识别任意无标签秘密。不要记录原始请求体、配置对象、凭证明文或密文，也不要把这些值拼入异常消息。

## RS256 签发与验签

`AccessTokenCustomizer` 沿用 POC 的 SAS 接口。服务端先建立会话，授权记录的 `sid` 和适用的 `tenant_id` 使用规范 UUID 字符串。主体名沿用 POC 的 `coalesce(username, phone)`，AT 的 `sub` 始终取账号 UUID。Web 授权范围分别为 `openid`、`openid platform` 和 `openid tenant`。签发前从同一数据库快照核对客户端登记与类型、适用的产品和订阅、账号、角色、会话、guard 和适用版本。过期时间取签发后 1800 秒与适用截止时间的最小值。

`Rs256JwtEncoder` 使用 ACTIVE 行共享锁协调轮换，按原始 JSON 签署单元素受众数组。ID Token 保留客户端受众及 nonce。使用 `AccessTokenVerifier.verify(token, expectedAudience)` 时，受众须来自可信配置。验签检查签名、签发方、受众、声明类型及时间，接口继续核验当前授权和会话状态。

V22 起业务 AT 必含整数 `authz_version`，与签发时的刷新会话一致。授权码保留签发时的任职、授权版本和认证序号。刷新和切企沿用原认证序号。首选企业命中重登门槛时，浏览器回到 Portal 登录页，不更改最近企业。原 OAuth 端点沿用 `invalid_grant` 错误结构。

### 个人工作区认证（Q29）

在 Portal 同源调用下表的 POST 接口，使用 JSON 和同源 Origin。响应禁止缓存。短信和密码验证复用现有登录限流。此流程无需产品订阅，不签发业务或专用管理员令牌。

| 接口 | 请求及结果 |
| --- | --- |
| `/api/auth/workspace/start` | 提交 `{}` 复用有效个人密码或短信 SSO。需要主动重登时提交 `{"reauthenticate":true}`。返回 `next=LOGIN` 和 5 分钟预会话，或 `next=WORKSPACE` 和独立工作区会话。两者均从响应头读取 `X-CSRF-Token`。 |
| `/api/auth/workspace/sms` | 带预会话 CSRF，提交 `phone`。发码成功返回 204。 |
| `/api/auth/workspace/login` | 带预会话 CSRF，提交 `phone` 及 `password` 或 `code` 之一。成功后消费预会话，轮换本人 SSO，返回 `next=WORKSPACE` 和工作区 CSRF。 |

`__Host-iam-workspace-pre` 与 `__Host-iam-workspace` 相互隔离。个人工作区必须与本人 SSO 同时有效，选择管理角色后每次校验任职、管理授权、认证序号与当前版本。收到 `REAUTH_REQUIRED` 时须本人重新认证。

### 专用管理和个人工作区（M2-05）

专用管理员通过 `/bff/admin/session` 取得与管理会话绑定的同名工作区 Cookie，服务端逐次核验两个 Cookie 及当前租户。两个站点均通过同源 `/api/v2/workspace/choices`、`/api/v2/workspace` 与 `/api/v2/tenants/{tenant_id}/` 访问，公网不转发内网接口。切换携带上下文版本、CSRF 和幂等键。租户接口核对路径与上下文版本，写请求另核对来源和 CSRF。

管理域的 `SELF` 不可新配，历史授权不能进入受委派工作区，专用管理员仍可撤销授权和停用角色。业务产品 `SELF` 沿用原范围规则。见 [Q30](../docs/open-questions.md#L18)。


## 管理端 BFF（3.6）

管理域使用 `/bff/admin/` 前缀。下面列出当前实现供管理前端联调。浏览器只保留管理域独立的 `__Host-iam-admin` Cookie，所有写操作要求同源 Origin 和当前会话的 `X-CSRF-Token`，不接受浏览器提供的 Authorization。接口响应禁止缓存。

| 同源接口 | 浏览器调用方式及结果 |
| --- | --- |
| `GET /bff/admin/session` | 通过同源 fetch 读取。响应头返回 CSRF 值。未登录返回 `{"authenticated":false}`，已登录另含 `entry`、`role`、`display_name`、`tenant_id` 和 `tenant_name`，平台入口的租户字段为空。 |
| `POST /bff/admin/login` | 仅提交 JSON `{"entry":"platform"}` 或 `{"entry":"tenant"}`。将当前窗口导航到响应的 `authorize`。同一预会话仅最新的授权事务有效，5 分钟过期。 |
| `GET /bff/admin/callback` | 由授权端点回跳。原子消费 state，兑换授权码并校验 nonce。成功后轮换 Cookie，302 至 `/platform` 或 `/tenant`。管理页需重新查询 session 取得新 CSRF 值。 |
| `GET /bff/admin/invitation-products` | 仅当前租户专用管理员可读，无参数。BFF 以会话租户调用 `GET /api/iam/tenants/{tenant_id}/products`，返回有效订阅的启用产品。 |
| `/bff/admin/api/admin/**` | 在原管理路径前加 `/bff/admin`，保留方法、查询参数和 JSON 请求体。服务端附加管理 AT，原管理接口继续校验角色和数据范围。一次性密码等敏感结果只展示一次。 |
| `POST /bff/admin/logout` | 空请求体。成功后将当前窗口导航到返回的 `redirect`，固定为 Portal 的 `/logout`。用户确认后由 Portal 同源 POST 清当前 SSO，停留在退出完成页。 |
| `POST /bff/admin/logout-all` | 空请求体。成功返回 204，服务端撤销账号全部会话并清理当前管理 Cookie。其他浏览器下次请求发现会话失效时清理本站会话。 |

各实例共享 PostgreSQL、Redis、`IAM_ISSUER`、`IAM_ADMIN_BFF_CLIENT_SECRET` 和精确登记的 `IAM_ADMIN_BFF_REDIRECT_URI`。管理域与认证域使用不同 HTTPS 主机。外部 TLS 由 Nginx 终止，BFF 通过 `127.0.0.1` 和当前 Spring Boot 实例实际监听端口调用原接口，需允许本机回环连接。启用应用自身 TLS 时证书也须适用于回环地址并受 JVM 信任。

Redis 以 Cookie 摘要定位会话，AT 和 RT 加密保存，存活时间受 RT 截止时间限制。代理和退出前，BFF 先用服务端已验签保存的到期时间判断 AT 是否过期。仅在本地判定过期或上游明确返回 401 `TOKEN_EXPIRED` 时按 sid 合并刷新，同一请求最多刷新一次。刷新结果不明时不复用原 RT。其他失效 401 需重新登录，权限不足 403 不触发刷新，503 不自动重发写操作。

查询管理会话时，账号、租户或成员处于临时保护状态会返回 503 并保留会话。BFF 对本地拒绝独立记录审计，目标固定为 `iam-admin-web`。原样转发的管理接口拒绝由上游记录。

管理站点只读展示预置的 `iam-admin-web`。管理 BFF 在转发前拒绝对它的配置替换和密钥轮换，返回 403 `FORBIDDEN_ADMIN_SCOPE` 并记录拒绝审计。该客户端的回调地址和密钥由部署运维人员维护，变更时需同步注册信息与各实例的部署配置。业务客户端仍可按权限通过管理站点维护。

在 `web` 目录执行 `npm run build` 构建 Portal 和公共管理平台，配置好 Docker、Nginx、OpenSSL、Chrome 和 Node 可加载的 Playwright 后，在 `server` 目录执行 `mvn -Pintegration -Dit.test=AdminBffIT,PortalBrowserE2E verify`。管理页面用例在 Chrome 访问真实双域站点，通过同源 BFF 完成登录、业务操作和退出，数据写入隔离的 PostgreSQL 和 Redis。单独验证 BFF 的浏览器用例保留空白管理域文档以隔离页面逻辑。

## 公共管理端 API

`/api/admin/**` 需要设置 `IAM_ISSUER`，请求携带 `iam-admin-web` 的 Bearer AT。过滤器验证 RS256 签名与单元素数组 `aud=["IAM_ADMIN"]`，再从 PostgreSQL 核对会话归属、有效期、账号版本、保护记录与实时角色。租户管理会话还核对租户与成员状态、版本和路径租户。轮换集成测试用隔离数据库的真实签名密钥和测试会话签发管理令牌。

- 原管理 BFF 的租户接口限当前租户。新版页面通过角色授权管理，旧版产品管理员接口默认关闭。成员列表包含已移除的关系，手机号仅返回脱敏值。重入只新建普通关系，不返回密码。
- 平台管理员与超级管理员可管理租户、账号、产品、订阅和客户端，查询审计与签名密钥元数据，执行 Guard 和 Outbox 运维操作。应用不提供平台角色授撤，成员编辑仅允许称呼和启停，审计员仅可查询审计。
- 平台管理员和超级管理员通过 `POST /api/admin/keys/rotate` 在线轮换，返回新 ACTIVE 元数据，独立审计动作是 `KEY_ROTATE`。基于同一旧钥的并发切换只有一次成功，冲突返回 409。旧钥在切换后 30 分钟内只验签，到期立即排除，下次定时刷新写入 RETIRED 和退役时间。可用 `GET /api/admin/keys` 核对状态。接口字段见 [OpenAPI](../docs/openapi-v1.yaml)。

### 敏感操作保护

管理端鉴权通过后，在业务执行前按请求计数，包括后续被业务拒绝的请求。各维度从首次请求独立开窗，任一超限返回 `429 RATE_LIMITED` 和 `Retry-After`（超限窗口中最长的剩余秒数，向上取整）。计数不可用时拒绝操作并返回 `503 AUTH_STATE_UNAVAILABLE`。成功、拒绝、限流沿用独立审计。

密码重置和成员移除按请求方法与路径识别，在参数绑定前计数。重置目标不是规范 UUID 时只计操作者额度。订阅写入在正文解析出 `DISABLED` 后、校验租户与产品 ID 前计数。

下表为 `iam.sensitive` 下的正整数配置及联调默认值。限额按固定窗口计算，成功告警按滚动窗口计算。

| 操作与配置前缀 | 限额 | 成功告警 |
| --- | --- | --- |
| 密码重置 `password-reset` | `window-seconds=900`，每目标账号 `per-target=3`、每操作者 `per-actor=10` | 同一窗口长度内，同一操作者重置 `alert-targets=5` 个不同账号 |
| 成员移除 `member-removal` | `window-seconds=60`，每租户内每操作者 `per-actor=10`，单次移除 1 人 | 同一租户 `alert-seconds=300` 秒内成功移除 `alert-members=20` 名不同成员 |
| 租户订阅停用 `subscription-disable` | `window-seconds=600`，每操作者 `per-actor=5`，每次提交 `DISABLED` 均计数 | 同一窗口长度内，同一操作者将 `alert-tenants=3` 个不同租户的订阅从 ACTIVE 改为 DISABLED |

订阅列表和写入成功响应均返回 `entitlement_version`。PUT 必传整数 `expected_version`，首次开通传 0，已有订阅传编辑依据的版本。缺失或非法返回 400。准备和写入时均在锁内核对版本，版本不匹配或已达上限且需要递增时返回 409 `RESOURCE_CONFLICT`。匹配且内容不变时保留版本。升级时同步更新管理端和其他调用方。

订阅写入沿用 `SUBSCRIPTION_PUT` 审计。版本冲突、新建即停用、重复停用均不会触发成功告警。开通、续期、恢复和全局产品目录操作不占用租户订阅停用额度。

同一操作者同一操作在 `repeated-limit-seconds=300` 秒内收到 `repeated-limit-threshold=3` 次 429 也触发告警。相同操作、主体和规则在 `merge-seconds=600` 秒内仅告警一次。WARN 日志按 `request_id` 关联审计，仅输出操作、规则、阈值、窗口和请求 ID。告警故障保留原请求结果，无自动封禁。

## 账号管理领域服务

- 平台改名、解绑、启停及重置密码均在写事务内锁定操作者和原管理会话，复核权限与版本。受保护的变更在建立保护前和变更事务内各复核一次。普通平台管理员不得对本人账号执行启停，包括重复启用。
- 授权复核依赖不可用返回 `503 AUTH_STATE_UNAVAILABLE`。提交结果不确定时返回 `500 INTERNAL_ERROR`，调用方应先核实实际状态，禁止自动重试。

- `PLATFORM_SUPER_ADMIN` 账号只由数据库运维管理。应用内账号列表和计数排除超管，详情返回 `NOT_FOUND`，绑定查询返回空列表。本人和其他管理员均不得通过应用改密、重置密码、改名、启停或变更绑定，写操作返回 `403 FORBIDDEN_ADMIN_SCOPE`。完成数据库换密后，超管仍可登录并管理其他账号。

### 超级管理员密码维护

本地 V3 首次换密可在仓库根目录执行 `./deploy/init-platform-admin.sh`。先停止 Java 后端，关闭其他 iam 数据库连接，保留 PostgreSQL 运行。仅用于未开放、无存量会话和缓存的本地环境。脚本读取根目录 .env 的 DB_PORT 和 DB_PASSWORD，连接本机 iam_center。按提示隐藏输入两次新密码，不能沿用引导密码。成功后从 .env 移除 IAM_BOOTSTRAP_ADMIN_PASSWORD，重启后端，从平台管理入口用 platform_admin 和新密码登录。已换密账号不可重复执行。隔离回归测试使用 `sh deploy/tests/init-platform-admin.sh`，需要 Docker。

V3 的 `must_change_password=true` 表示等待数据库换密。此时禁止签发管理会话，不进入 Web 强制改密流程。已有数据库中仍为 true 的超管按相同方式处理，已完成换密的账号无需重复操作。

首次启用前，在未对外开放且没有存量会话和缓存的环境下，由运维离线按 PLATFORM 策略生成新密码和兼容 `AccountPasswordEncoder` 的哈希。通过受控数据库客户端绑定参数，按目标账号 ID、超管角色和待换密标记匹配，在同一事务更新 `password_hash`、`must_change_password=false`、`account_token_version=account_token_version+1` 和 `updated_at`。核对只更新一行再提交。禁止只清标记或将明文密码写进 SQL 和日志。

已上线账号轮换还须协调登录和刷新，按账号状态保护流程在同一事务撤销全部刷新会话、令牌和 Web SSO，登记 Outbox 并核实账号版本和撤销状态发布成功。不得只改密码哈希。修改启动配置不会轮换已有凭证。

### 普通账号管理

- 平台不提供独立建号接口。引导完成后，新增运维账号由数据库维护，使用独立用户名、独立密码哈希、`account_type=PLATFORM`、`platform_role=PLATFORM_SUPER_ADMIN`，手机号留空。超管须在数据库完成换密并清除强制改密标记后登录。账号列表按显示名、用户名、完整手机号或手机号后四位检索，手机号字段脱敏。微信绑定摘要不含 openid、unionid，解绑同时匹配账号和绑定 ID。
- `AccountAccessService` 由管理端在完成会话鉴权后调用。全局停用前检查租户有效管理员，停用撤销所有刷新会话与 Web SSO，重新启用保留停用时的版本，不会恢复旧会话。
- 平台核验目标身份后，管理端使用已认证操作者 ID 调用 `AccountAccessService.resetPassword`。服务在保护前和写入前复核操作者为有效的平台管理员或超级管理员。禁止重置超级管理员和本人账号。本人改密走阶段 3.3。
- 重置按目标账号类型独立生成密码，提交后仅一次返回。对外只映射 `initial_password` 和 `must_change_password`，不得缓存或记录明文。允许平台重置的专用管理账号须在 Web 改密。个人账号一律拒绝平台重置，密码由本人设置或找回，历史角色不影响判定。重置递增账号版本，撤销全部刷新会话、刷新令牌及 Web SSO，保留微信绑定。
- 密码重置和账号状态变更由 `GuardedAccountPublisher` 接入保护与补偿流程。返回 `COMMITTED_PENDING_PUBLICATION` 表示数据库已提交，等待 Outbox 补发，调用方不能重做业务写入。撤销单个会话时尝试即时发布。一次撤销多个会话时，账号版本和会话撤销在同一事务中提交，账号状态仍尝试即时发布，会话状态交由后台 Outbox 任务发布，返回上述待发布结果。

### 微信登录配置与手机号核验

V8 完成后，运行时从 `iam_client_metadata` 读取 AppID、AppSecret 密文和版本。无需配置 `WECHAT_APP_ID` 或 `WECHAT_APP_SECRET`。保留用于解密的 `IAM_WECHAT_KEK` 及仍在使用的各版本主密钥。

微信登录按 client_id 确定产品，要求 WECHAT_MINI 且产品已启用。IAM 用 AES-256-GCM 加密 AppSecret，按版本读取专用 KEK，解密失败返回 503，不调用微信。新增小程序只需在管理后台登记。替换配置后旧绑定票据失效。

升级前备份数据库并停止旧实例。所有实例注入相同的 IAM_WECHAT_KEK（生成方式同上，禁止复用签名 KEK）。有旧小程序时保留旧 iam.wechat.secret-refs（默认 WECHAT_REPORT_APP_SECRET）及其引用值。Spring Boot 启动时由 Flyway V8 逐条加密后删除引用列，任一引用不可用则整批回滚，补齐后重试。完成后移除旧引用配置，同步发布新版管理端。

轮换时先给所有实例增加 IAM_WECHAT_KEK_V2，再将 IAM_WECHAT_KEK_VERSION 从默认 1 切至 2，按部署方式重启生效。新写入使用版本 2，旧数据按原版本解密。通过管理端重新提交旧小程序配置，查询 `SELECT wechat_app_secret_key_version,count(*) FROM iam_client_metadata WHERE client_type='WECHAT_MINI' GROUP BY 1` 确认旧版本已清空后再从在线配置移除旧密钥，备份恢复仍需对应版本。后续版本以此类推。

用户在每个小程序首次登录时分别授权手机号。不同 AppID 核验到相同手机号时，分别绑定同一已有个人账号。后续按 AppID 和 openid 查询，解绑只删除目标身份。`unionid` 仅预留，接入多个小程序无需绑定微信开放平台。

`POST /api/auth/wechat/login` 仅接收 `client_id`、`code`。先查登录来源 IP 额度，无效微信登录码计入 IP 失败次数。找到绑定后再检查账号与 IP 额度。未绑定返回 409 和 300 秒一次性 `binding_ticket`，不能用作会话。已绑定的个人账号按业务 Web 规则自动进入租户。签发事务重查绑定、注册和租户授权，保存会话和最近租户。无可用租户返回 403。

小程序绑定使用 `WechatPhoneVerifyProvider`（`WECHAT_PHONE_CODE`）。`POST /api/auth/wechat/bind` 只接收 `binding_ticket` 和 `phone_code`。绑定服务原子消费凭证并复核客户端映射，传入服务端构造的 `PhoneContext`。校验手机号授权码后从共享服务取微信凭据，按需解密 AppSecret。每个授权码只提交一次。只接受水印 AppID 一致、区号为 86 的号码，返回标准化的 11 位手机号。调用方仅用该结果匹配已有个人账号。

未匹配到个人账号返回 403 并提示联系租户管理员。超级管理员禁止通过应用新增绑定，返回 403 FORBIDDEN_ADMIN_SCOPE。同一 AppID 下账号或 openid 已有绑定时返回 409。签发前再次核对注册、账号与租户，身份记录、会话及最近租户一起提交，失败需重新登录获取凭证。绑定按 AppID 和 openid 组合的带密钥摘要限流，默认每 600 秒 5 次，支持 `iam.wechat.bind-window-seconds` 和 `iam.wechat.bind-requests`。同一窗口时长内 3 次冲突或 5 分钟内 3 次 429 触发告警，同一规则和主体 10 分钟内合并。

不得记录密钥、令牌、授权码、原始手机号或包含令牌的请求 URL。

#### 共享微信调用凭据（WX-01）

`WechatAccessTokens` 供手机号核验和 IAM 内部后台调用复用。WX-01 不开放服务路由。每次使用前复核登记映射、产品状态和凭证指纹。替换密钥或 AppID 后旧映射立即不可用，旧密文按 TTL 清除。Redis 键 `iam:wechat:token:{摘要}` 按客户端、产品、登记密文指纹和 AppID 隔离。条目使用 WechatSecrets 加密并绑定独立用途和缓存键。主密钥轮换须在所有副本配置新版本，再切换写入版本，保留旧密钥直至旧登记已替换、旧缓存过期。禁止向业务方授予该前缀权限。

仅在事务外以普通模式 POST stable_token。以发起时间计算到期，返回剩余整秒。按需提前刷新，提前量取剩余寿命的 10% 和随机 120 至 180 秒的较小值，至少 1 秒。租约按最长读取、连接、两次缓存超时和 1 秒余量合计，默认 8 秒。原值比较合并并发刷新，只有持有者能写回及释放租约。明确拒绝当前版本时先失效，按登记限制 5 秒内至多一次拒绝重取。版本已变化时复用仍可用的当前值。

手机号接口明确拒绝调用凭据时，只清除本次使用的版本。当前首绑仍返回 503，不重发手机号授权码。下次请求按现有租约和冷却规则合并取证。授权码错误、传输失败和迟到的旧版本拒绝均不清除新凭据。缓存拒绝反馈失败计入 `reject_error`。

以下是每个 IAM 实例的 Spring 配置默认值，生产容量另行联验。

| `iam.wechat.token` 下的属性 | 默认值 | 说明 |
| --- | --- | --- |
| `phone-concurrency` / `background-concurrency` | 8 / 2 | 取证入口独立并发上限，满额立即失败。两个 HTTP 客户端分别使用独立连接池 |
| `connect-timeout` | 1s | 取证连接超时 |
| `phone-timeout` / `background-timeout` | 5s / 2s | 两类取证的 HTTP 读取超时 |
| `cache-timeout` / `wait-timeout` | 500ms / 2s | 单次凭据缓存命令等待时间及合并刷新轮询预算 |
| `fallback-per-second` | 2 | 缓存读取或抢租约故障时，仅手机号核验允许每秒限额内普通直取，仍占用手机号额度 |

写回失败时手机号核验可使用本次新取的凭据，禁止再次取证。后台遇缓存故障返回 AUTH_STATE_UNAVAILABLE。此降级不绕过绑定票据、限流或身份状态检查，Redis 整体中断仍可能使绑定提前失败。原登录和手机号交换 HTTP 连接及读取超时保持 3 秒和 5 秒。

监控 `iam.wechat.token.events` 的 `usage` 与 `event`（命中、取证、故障、直取、过载等固定分类），`iam.wechat.token.duration` 按用途统计上游耗时。核对 fetch、fallback、cache_error、publish_error、busy 和 wait_timeout 增量。禁止将客户端、令牌、手机号、密钥、响应体和 URL 作为指标标签或追踪字段，关闭出站报文和 Redis 命令参数采集。

## 短信验证码（企业邀请专项阶段 3）

`SmsVerificationService.send` 发码，`SmsPhoneVerifyProvider` 通过 `SMS_CODE` 核验并返回标准化手机号。调用方先校验 Portal 流程，再以服务端预会话或本人会话摘要构造 `SmsContext`。LOGIN 仅限业务入口，SET_PASSWORD 从本人账号取号，RESET_PASSWORD 用于普通员工找回。ACCEPT_INVITATION 从有效邀请取号并绑定内部邀请 UUID。服务本身不查账号、不建号、不写成员或 SSO。邀请发码和确认共用独立邀请预会话。

模拟联调和依赖模拟收件箱的自动化测试使用 `dev`（可与 `local` 同用）。单独使用 `local` 时，未开启阿里云短信才注册模拟网关。没有网关时，发码和验码均返回 AUTH_STATE_UNAVAILABLE，密码登录独立可用。联调时在同一进程内调用 `MockSmsGateway.take(标准化手机号, 用途)` 读取最后一条模拟短信，仅读一次。到期后不可读，每 30 秒清理，最多保留总量小时上限条。无明文日志、取码 HTTP 接口或固定万能码。

| 配置项 | 初值 | 作用 |
| --- | ---: | --- |
| `iam.sms.ttl-seconds` | 300 | 从发码预占开始计时，六位数字，错码不续期 |
| `iam.sms.max-errors` | 5 | 单码达到错误上限即失效 |
| `iam.sms.resend-seconds` | 60 | 同一标准化号码跨用途共享重发间隔 |
| `iam.sms.phone-per-hour` | 5 | 单号码每小时 |
| `iam.sms.phone-per-day` | 10 | 单号码每 24 小时 |
| `iam.sms.ip-per-hour` | 60 | 可信来源 IP 每小时，沿用登录代理白名单 |
| `iam.sms.total-per-hour` | 1000 | 全实例每小时合计 |

配置均为正整数，各实例保持一致。沿用首次发送起算的独立固定窗口。Redis 原子预占，超限返回 429 和最长剩余等待秒数，不扣其他额度。预占后同一上下文前码失效，网关确认后新码方可消费。网关失败按已尝试发送保留额度，未确认的码不可用。过期、错码和重复核验统一拒绝为 INVALID_CREDENTIALS。

短信状态仅供 IAM 使用。沿用登录限流的 HMAC 实现和外置 `IAM_JWK_KEK`，摘要前缀分离。密钥轮换会使存量短码和限额失去匹配。Redis 仅存临时摘要、状态及计数。审计动作 `SMS_SEND`、`SMS_VERIFY` 的目标仅为固定用途。重复限流按手机号摘要、IP 摘要及总量分别告警，单码错误耗尽及依赖故障输出脱敏警告。

### 公司短信调用与计费（专项 7.2）

- [Q10](../docs/open-questions.md) 采用阿里云国内短信 [SendSms](https://help.aliyun.com/zh/sms/developer-reference/api-dysmsapi-2017-05-25-sendsms)。该接口投递模板消息，六位数字的生成、五分钟有效期、错码次数和一次性核验均由 IAM 管理。四种用途共用签名和模板，每次只提交一个号码及字符串变量 `code`，保留前导零。接口单用户上限为每秒 5000 次。请求超时后送达状态不确定，不自动重试。
- [阿里云默认限额](https://help.aliyun.com/zh/sms/user-guide/message-rules)按同签名同号码分别为每分钟 1 条、每小时 5 条、每天 10 条。同一号码还受跨发送方每天 40 条的限制。上游分钟和小时按北京时间自然窗口计数，与 IAM 的计时起点不同。保留上表初值和独立 IP、总量限制。即使本地放行，窗口差异、其他业务用量或账号自定义限额也可能导致上游拒绝。此时按网关失败处理。
- [国内短信计费](https://help.aliyun.com/zh/sms/product-overview/billing-overview)按签名、括号和替换变量后的正文计算。当前共 33 字，未超过 70 字，按一条核算。长短信按每 67 字一段向上取整。成功回执计费，72 小时内明确失败不计费，满 72 小时未回执适用上游超时计费规则。实际单价和用量以公司套餐及账单为准。请求受理不代表手机已收到短信。

### 阿里云网关配置（专项 7.3）

通过 IAM 进程的环境变量注入[示例文件](../deploy/.env.example)中的六个 `IAM_SMS_ALIYUN_*` 项。仅 local 配置自动导入仓库根目录的 .env。不要将实际密钥写入版本库、命令行或前端构建。使用具备 `dysms:SendSms` 权限的凭证，发送不依赖模板查询权限。

| 变量后缀 | 值 |
| --- | --- |
| `ENABLED` | 仅显式设为 `true` 才启用真实发送，默认关闭 |
| `ENDPOINT` | 固定为 `dysmsapi.aliyuncs.com`，SDK 使用 HTTPS |
| `ACCESS_KEY_ID`、`ACCESS_KEY_SECRET` | 同一账号下配套的凭证 |
| `SIGN_NAME` | 已审核的签名原文，不加方括号 |
| `TEMPLATE_CODE` | 已审核模板的 `SMS_` 加数字编号，模板仅含 `${code}` |

单独使用 `local`、`test` 或生产环境时，显式开启并配齐阿里云参数后会发送真实短信。开启后配置不全不会回退模拟。`test` 关闭开关时短信不可用。除 `local,dev` 外，混用 local、dev 或 test 与其他环境时两个网关都不加载。关闭开关或缺少完整配置时保留密码登录。变更配置后重启服务。不要启用 SDK 请求跟踪或记录出站请求 URL。

短信客户端使用阿里云 SDK 的请求与响应模型和 ACS3 签名工具，独立配置 OkHttp 连接 2 秒、读取 3 秒、调用 5 秒超时。禁止重定向和自动重发，包括上游返回 HTTP 503 且 `Retry-After: 0` 的情况。仅 HTTP 200 且 `Code=OK` 允许激活验证码。上游流控、超时、异常及不完整回包均走原有 503，IAM 本地限额仍返回 429。不要依赖上游异常原文进行日志或审计。

`mvn -Pintegration -Dtest=AliyunSmsGatewayTest,AliyunSmsClientTest -Dit.test=AliyunSmsIT verify` 使用本机模拟上游、虚拟凭证及隔离容器，不发真实短信。单测校验 SDK 请求、环境隔离、分段慢响应与禁止重发。集成测试覆盖实际 Portal、网关和数据写入，仅替换出站客户端。

### 人工收码验证（专项 7.4）

`AliyunSmsLiveCheck` 不进入默认测试。仅在电脑有图形桌面、Docker 可用且本人明确同意收取真实短信时执行。先在仓库根目录的本地 .env 中配置上述端点、凭证、签名及模板。测试仅载入这五项，真实开关仅对本次隔离测试生效。将下方的 `NNNN` 换为获准接收号码的最后四位，在 server 目录运行。

```sh
mvn -Pintegration -Dtest=AliyunSmsGatewayTest,MockSmsGatewayTest \
  -Dit.test=AliyunSmsLiveCheck -Djava.awt.headless=false \
  -Diam.sms.live=true -Diam.sms.liveSuffix=NNNN verify
```

确认弹窗中的用途及费用后输入完整号码。测试依次验证接受邀请、首次设密、短信登录、找回密码。每步仅发送一次，最多四条，可能计费。成功后距上次受理满 62 秒再发下一条。验证码仅在本机弹窗中输入。单次输入等待最多 4 分钟，取消、超时或失败即停止，不自动补发。测试使用随机端口和临时 PostgreSQL、Redis，用户、邀请及密码均为隔离数据。按各步骤的 `LIVE PASS` 记录结果，并核对测试容器和端口退出。不要将手机号、验证码或凭证写入验收记录。

## 账号密码

新密码由 `AccountPasswordPolicy` 校验，只允许 ASCII 大写字母、小写字母、数字和 `!@#$%^&*()-_=+`。空格、控制字符、中文及 Emoji 均不允许。

| 账号类型 | 长度 | 最少字符类别 |
| --- | --- | --- |
| PERSONAL | 8～32 位 | 3 类 |
| TENANT_ADMIN | 12～32 位 | 3 类 |
| PLATFORM | 16～32 位 | 4 类 |

`AccountPasswordEncoder.encode` 需要指定账号策略，违规时抛出 `IllegalArgumentException`。每次调用 `generate()` 独立生成符合所选策略的 24 位随机密码。首次引导使用环境变量中的平台密码。

`matches` 兼容既有 `{bcrypt}` 哈希，不对旧密码套用新规则，保留首尾空白。未设置密码时核验返回 `false`。空串、无效 Unicode 或超过 72 个 UTF-8 字节的输入也返回 `false`。

## 租户与成员管理

[TenantCodeService.check](src/main/java/com/iam/tenant/TenantCodeService.java) 归一化编码后查询编码及派生用户名，包含停用记录。预查不占号。

[TenantService.create](src/main/java/com/iam/tenant/TenantService.java) 接收已认证平台管理会话的操作者 ID、租户名称和编码。调用方不得开启外层事务。创建事务复核平台权限、名称、编码和派生用户名，写入租户、专用管理员账号及管理员成员关系。编码或用户名冲突（含并发抢占）抛出 `RESOURCE_CONFLICT`（409），任一写入失败均回滚。

提交后返回租户、账号 ID、用户名和一次性初始密码。初始密码不得缓存或写日志，账号首次登录须改密。管理端通过 `GET /api/admin/tenant-code-availability` 预查，通过 `POST /api/admin/tenants` 独立提交。详见[创建流程](../docs/iam-v1-business-flows.md#租户和初始管理员)。

平台管理员通过 TenantService.rename 更正名称，编码和版本保持不变。setStatus 在启停变化时递增租户版本。启停和成员资格变更通过 AuthStateService 发布，返回 COMMITTED_PENDING_PUBLICATION 时业务已提交，等待 Outbox 补偿，不能重做变更。

[MemberService](src/main/java/com/iam/tenant/MemberService.java) 的 Actor 只能来自已校验的租户管理会话，路径租户单独传入。直接创建普通成员的 POST 已下线。邀请流程在核验手机号后使用 AccountService.personalForMembership，与成员同事务创建无密码个人账号或复用原账号。已移除关系永久只读，重新接受新邀请将另建版本为 1 的 MEMBER，保留旧邀请关联。见[智能填报联调](../docs/store-copilot-integration.md)。

update 用 Patch.namePresent 区分省略称呼和显式清除。单改称呼不撤权，启停或移除只在状态变化时递增当前关系版本，禁用与移除同事务撤销该关系下的活动会话及 RT。恢复后需重新登录。每个租户只有建租时创建的一名专用管理员。成员接口不能提升个人账号，个人账号的历史角色也不生效。成员和全局账号操作在租户锁内保护唯一管理员，禁止停用或移除。

**仅限 M4 切换前的 V1 旧测试环境。** 新环境默认关闭 `iam.legacy.product-admin-enabled`，成员移除不锁定或更新旧名单，原成员核验响应保留 `product_admin=false` 和 `admin_version=1`，实际授权按 V2 处理。只有旧测试环境需要设置 `IAM_LEGACY_PRODUCT_ADMIN_ENABLED=true`。巡店切完 V2 后按 Q31 直接清理旧名单、相关路径和开关。

在旧测试环境，[ProductAdminService](src/main/java/com/iam/tenant/ProductAdminService.java) 按有效订阅列出产品。只有租户专用管理员可写完整名单，提交 roster_version 和去重的 membership_ids。过时版本返回 409，结果不明先回读。临时停用保留记录，移除在同一事务撤销该关系下含停订产品的全部管理员授权。名单和个人授权分别计数，均不改变 entitlement_version。管理员身份以实时核验为准。

## 刷新会话归档

V4 新增 `iam_refresh_session_archive`。每个实例默认每分钟归档最多 500 条空闲期限已到的刷新会话（空闲期限不晚于绝对期限）。通过 `iam.refresh-session.archive-cron` 调整 Spring 六段 cron 表达式，设为 `-` 可停用。正在加锁或仍有会话状态待发布的记录留待后续处理。

归档和删除会话及其全部 RT 哈希在同一事务内完成。单个 RT 到期不会触发清理。归档表仅保留会话标识、账号、租户、客户端、状态和时间信息，目前不自动删除归档摘要。

## 授权保护残留告警与恢复

V22 的 `iam:org:authz:T` 及 `iam:authz:T:M:P` 沿用下方保护与恢复流程。正常值是正整数，保护期为带操作号的 BLOCKED 对象。超过 500 个任职时，全部相关键先进入保护，在策略锁内复核权限、影响集、版本与幂等回执，再按任职排序分批更新，最后提交策略和保护键补偿记录。批量更新使用独立事务，连接池需留出批次连接。中断时先核查请求审计与 Outbox。若新策略未提交，已完成批次的会话仍保持撤销，禁止手工降版本或恢复原令牌。目录提示 `iam:org:dir:T` 在提交后异步合并发布，重启时分段读取已提交的目录版本补发，禁止对其设置保护。

V5 给 `iam_auth_state_guard` 增加 `recovering`。V6 增加可空的 `existed_before`，记录写入保护时权威行是否存在。旧记录保持 NULL，不推断历史状态。所有实例升级完成后再开放恢复操作。调用 `AuthStateService.change` 时，参数、权限、约束与影响集合检查都放在 `validate`，首次检查失败不会创建保护记录。业务事务重新检查归属和前置条件。`validate` 只读，可加行锁，所有业务写入放到 `mutate`。

**二次校验拒绝**　只有在保护归属核验通过、尚未进入 `mutate` 时，`validate` 抛出的 `FORBIDDEN_ADMIN_SCOPE`、`ACCESS_DENIED`、`RESOURCE_CONFLICT`、`SESSION_REVOKED`、`INVALID_TOKEN` 或 `TOKEN_EXPIRED` 才走自动补偿。服务回退到二次校验前的保存点，跳过业务写入，为有权威行的键在同一事务登记 Outbox。提交后重读最新状态，按操作号发布并释放保护。调用方收到原业务错误。Redis 发布失败由 Outbox 重试，不重放业务写入。

缺少权威行的键保留保护，不新建补偿记录，按下方超时恢复流程处理。归属变化、其他校验异常、业务写入异常或事务失败不走上述拒绝分支，不能据此解除保护。事务提交结果未知时以数据库中已提交的 Outbox 和 guard 为准。

- `iam.guard.timeout-seconds` 默认 300，必须为正。每隔 `iam.guard.scan-delay`（默认 `PT1M`）采样一次。通过受保护的 Actuator metrics 读取 `iam.auth.state.guard.overdue` 和 `iam.auth.state.guard.oldest.seconds`。前者大于零时每次采样输出 WARN，包含数量及最老记录年龄。多实例观察同一数据库，取最大值。
- 配置 `IAM_ISSUER`（`iam.issuer`）为签发方的固定地址，未配置则拒绝请求。接口仅接受平台管理员或超级管理员的 IAM_ADMIN Bearer AT，实时检查账号、版本、平台会话和保护记录。审计动作是 `GUARD_LIST` 和 `GUARD_RECOVER`。
- `GET /api/admin/auth-state/guards?page=1&size=20` 仅列出超时记录，按创建时间和键排序。逐条将返回的 `state_key`、`operation_id` 作为 JSON 对象提交到 `POST /api/admin/auth-state/guards/recover`。同一次操作涉及多个键时每个键分别恢复。
- 204 表示已按数据库快照恢复并清理同一操作的记录。首次创建回滚时，仅在原先和当前都无权威行、无待发布记录且缓存缺键或为同主保护时，才撤销写入许可并恢复为缺键，此后可重新创建。404 时重新查列表，若保护仍在，核实权威业务行是否缺失。409 时核对操作归属、超时时间、Redis 保护和版本。503 时检查数据库、Redis，恢复依赖后可用原参数重试。禁止直接删保护键或重放业务变更。

## Outbox 自动补偿与告警

授权变更提交后先直写 Redis。写入 Outbox 时预留 2 秒给直写，补偿任务按 `iam.outbox.retry-delay`（默认 `PT1S`）间隔轮询，每轮最多处理 64 条。多实例用 PostgreSQL `SKIP LOCKED` 逐条领取，领取后即释放连接。进程中断后 30 秒可再次领取。新任务覆盖同键旧任务时须更新 `updated_at`、重置失败次数和错误，防止旧任务清理新记录。

- 补偿按最新权威行发布。保护键核对操作号，普通回填不得覆盖 BLOCKED，会话复用撤销和 TTL 规则。失败只保存错误码，依次等待 1、2、4、8 秒，按两倍增长至最多 300 秒。
- `retry_count >= iam.outbox.max-attempts`（默认 12）视为死信。停止自动领取，保留原记录和保护，手动失败仍保留。各实例应使用相同阈值，调高阈值会使符合条件的死信重新参与调度。
- 每隔 `iam.outbox.scan-delay`（默认 `PT1M`）更新 Actuator 的 `iam.auth.state.outbox.backlog`（含死信的总量）、`iam.auth.state.outbox.dead.letters`（死信量）和 `iam.auth.state.outbox.oldest.seconds`（最老记录年龄）。存在死信、总量达到 `iam.outbox.backlog-limit`（默认 100）或年龄达到 `iam.outbox.age-limit-seconds`（默认 60）时输出脱敏 WARN。多实例取最大值。
- 使用与 guard 运维相同的平台管理凭证，调用 `GET /api/admin/auth-state/outbox?page=1&size=20` 查询，按创建时间和键排序。`next_retry_at` 是 Unix 秒，死信不按此时间自动执行。修复依赖或排查状态冲突后，将单个 `{"state_key":"…"}` 提交至 `POST /api/admin/auth-state/outbox/retry`，立即重试。204 表示完成，404 时检查任务和权威行，409 时检查保护归属或并发更新，503 时检查依赖。审计动作是 `OUTBOX_LIST` 和 `OUTBOX_RETRY`。

## 内部成员接口的服务身份

在内网 IAM 实例直接终止 TLS。通过外部 Spring 配置提供服务器证书、私钥和只信任业务服务签发机构的信任库。使用 `client-auth: want` 时，缺证书的请求在成员接口返回 401，证书链不可信的连接在 TLS 握手阶段终止。禁止启用转发头解析或把内部路径发布到公网。现有公共网关不转发该路径。普通 HTTP、BFF 密钥、用户令牌、请求头和旧模板的 `IAM_INTERNAL_FORM_SECRET` 均不能建立服务身份。

```yaml
server:
  forward-headers-strategy: none
  ssl:
    enabled: true
    client-auth: want
    certificate: file:/run/iam/server.crt
    certificate-private-key: file:/run/iam/server.key
    trust-certificate: file:/run/iam/service-ca.crt
iam:
  internal:
    services:
      - service-id: form-api
        product-code: FORM
        certificate-sha256: ${FORM_CERT_SHA256}
        sources: ["10.42.0.15/32"]
```

登记客户端叶证书 DER 的 64 位小写十六进制 SHA-256 指纹。每张证书只能登记一次，每个服务只对应一个产品。轮换期间允许同一服务同时登记新旧证书，切换后撤下旧登记。来源填写直连地址或 CIDR。未登记任何服务时，内部成员接口默认拒绝所有调用。

Store 使用 [POST memberships/verify](../docs/store-copilot-integration.md#工单-20-有效成员核验) 实时核验任期，GET memberships/{membership_id}/invitation-grant 读取本次邀请依据。按服务证书确定产品，读主库。旧 members/active-batch 和账号邀请依据保留给原调用方。历史 members/batch 仅用于展示。

V2 权限目录由产品发布流水线调用 `PUT /internal/publisher/v2/products/{product_id}/catalog`。仅在内网实例设置 `iam.internal.publishers`，登记格式与 `iam.internal.services` 相同，包含独立的 `service-id`、对应的 `product-code`、发布证书的 `certificate-sha256` 和直连来源 `sources`。列表留空时拒绝发布。发布与业务运行证书指纹重复会阻止启动。

巡店在其 server 目录执行 `node prisma/generate-platform-v2.mjs --check` 校验清单，按[发布契约](../docs/platform-v2/03-contract.md)用独立证书提交 `prisma/platform-v2-catalog.json` 全文。一次发布使用一个 UUID 作为 `Idempotency-Key`，同一请求重试沿用原键。首次开启有效订阅及首次发布会补齐内置角色。预约订阅生效后每分钟检查并补齐，已有角色及成员授权保持原样。

`iam.internal.verify.per-minute.<服务 ID>` 单独配置每分钟正整数额度，缺少服务额度时 verify 返回 503。参见[部署登记](../deploy/clients/store-copilot/README.md)。回源默认每实例每服务 120 次/分钟。

成员检索、历史回填、有效成员核验和定向邀请依据按服务 ID 和操作分别限流，所有租户共享该服务的操作额度。除 verify 外，`iam.internal.members-per-minute` 默认 120，可按实际调用量调整为正整数。通过身份和来源验证后开始计数，Redis 原子计数窗口为 60 秒。超出额度返回 429 和 `Retry-After`，限流或授权依赖不可用时拒绝读取并返回 503。独立审计记录服务、产品、路径租户、操作、请求 ID 和结果，不记录关键词或批量 ID 列表。

## 刷新会话

`RefreshTokenStore.create` 接收服务端已认证上下文，按状态键排序加锁，在同一事务内保存初始版本、签发 AT、仅持久化 256 位 RT 的 SHA-256 小写十六进制摘要并登记会话 Outbox。授权回调在该事务内执行，只接收 AT。提交后按 sid 发布。空闲期 `iam.refresh.idle-ttl` 默认为 7d，绝对期限 `iam.refresh.absolute-ttl` 默认为 30d，均须为正整数秒的时长。空闲截止不超过绝对截止。

Web 的 `RefreshTokenRotationAuthenticationProvider` 接收 SAS 已通过 Basic 认证的请求。小程序通过 `POST /api/auth/refresh` 提交 `client_id`、`refresh_token`，校验小程序登记后调用 `RefreshTokenStore.refreshMini`。二者先核对归属，已消费凭证独立提交整条 sid 撤销并同步尝试发布，再报告重放。Web 将稳定业务码放入 OAuth2Error 的 description 供兑换端点映射到 code。正常轮换不更新版本、偏好和绝对截止。空闲截止只延后，不因实例间配置不同而提前，也不超过原绝对截止。刷新请求在确认凭证归属前被拒绝时，审计只记录固定目标和错误码，不记录凭证及请求参数。业务刷新成功沿用原租户、membership_id 和 membership_version，`tenant_fallback=false`。重放返回 HTTP 401 和 `REFRESH_REPLAY_DETECTED`。

关联产品停用时，小程序提交未消费的 RT 返回 `403 ACCESS_DENIED`，保留未消费状态。归属匹配的已消费 RT 仍触发重放撤销。通过产品或订阅管理接口停用再恢复后，受影响的旧会话因订阅版本变化无法继续刷新。

业务订阅自然到期时，若 RT、会话和各项授权版本仍有效，Web 刷新返回 `invalid_grant` 并携带 `PRODUCT_NOT_SUBSCRIBED`，小程序刷新抛出同一业务码。失败审计记录该原因。签名期间跨过订阅截止时间也会回滚续期，保留原 RT 未消费状态。会话过期与已消费 RT 重放仍分别按 `SESSION_REVOKED` 和 `REFRESH_REPLAY_DETECTED` 处理。

## 内部授权状态回源

`POST /internal/iam/auth-state` 与成员接口共用 mTLS、证书产品映射和来源白名单。各实例按已登记的服务 ID 独立限流，`iam.internal.auth-state-per-minute` 默认 120 次，计数不依赖 Redis。指标 `iam.auth.state.lookup.limited` 记录限流，`iam.auth.state.lookup.pending` 记录需要补偿的请求。

回源与内部成员接口均使用 UTF-8 JSON。使用 [回源协议](../docs/iam-cross-language-integration-guide.md) 中的 accountId、tenantId、membershipId、productCode、sid。200 只代表同一 PostgreSQL 快照读取成功，业务方仍须检查 BLOCKED、撤销、版本和时间窗。缓存写入在事务外执行，保护态由原操作或受控恢复任务处理。Redis 不可用时同样返回数据库快照，未发布的普通状态和会话按键登记补偿。登记前按序取得状态锁并复核会话，已归档的会话不再排队。普通回源仅在读标记仍有效时修复损坏的缓存，不能覆盖保护态、已撤销会话或更新的版本。

## 当前退出

两个退出接口 `/api/auth/logout` 和 `/api/auth/logout-all` 使用 AT 时均要求 `Authorization: Bearer <AT>`，方案名大小写须与 `Bearer` 完全一致。小写 `bearer` 或其他大小写组合返回 `401 INVALID_TOKEN`，不会撤销会话。仅使用 Portal Cookie 的调用不受影响。

BFF 以 Bearer AT 调用 `POST /api/auth/logout`，成功返回 204。该调用只撤销已验签且仍有效的当前 sid 及其 RT，提交后同步尝试发布 REVOKED，发布失败保留 Outbox。随后 BFF 清理本站会话并顶层跳转 Portal。Portal 在同源页面用 `__Host-iam`、Origin 和 `X-CSRF-Token` 调用相同接口，不携带 Authorization。仅撤销当前 SSO 并清除该 Cookie，退出页不自动发起授权。

Portal 的可信来源取固定 `IAM_ISSUER` 的 HTTPS Origin，按浏览器格式使用小写主机名，省略默认端口 443，保留其他端口。单次退出的顶层导航目标为 Portal 的固定路径 `/logout`。用户确认后才发出同源退出请求。Cookie 只交给浏览器管理，数据库只存其 SHA-256 摘要。

## Web SSO 会话基础（3.3 第 1 项）

`PortalSession.create` 接收服务端核验后的账号 ID、版本、预会话期限及认证方式。创建独立的 32 字节随机 Cookie，数据库保存摘要、账号版本及认证方式，空闲期限 8 小时、绝对期限 24 小时。返回的 Cookie 设置 `__Host-iam`、`HttpOnly`、`Secure`、`SameSite=Lax`、`Path=/`，无 Domain。CSRF 值不写入日志。

`reuse` 供授权页读取 SSO。创建和复用均按既有账号状态键取事务锁，检查实时账号状态、版本及 guard。复用还锁定 SSO 行，再检查撤销和双期限，续期不超过原绝对截止时间。并发全局退出或改密更新版本后，旧上下文不能创建或复用 SSO。Cookie 写操作继续通过 `authenticate` 校验同源和 CSRF，退出及全局撤销沿用原实现。

SSO 已接入服务端密码和短信登录、改密门禁和 SAS 授权。管理入口只复用对应专用账号的 PASSWORD 会话，SMS_CODE、INVITATION 和 UNKNOWN 均须重新验密。授权时重新检查角色、强制改密及租户范围。`WebSasIT` 用 HTTP 客户端保存初始授权请求，读取 302 响应的 Cookie 和 CSRF 头，验证登录后继续原授权、单租户管理授权和改密后重新登录。测试还覆盖授权码兑换、本人查询、业务切换、退出和下一次 SSO 登录。

## Portal 页面初始化（3.5）

静态 Portal 无法读取上一跳的 302 响应头。同源页面通过 `GET /api/auth/portal-context` 临时读取当前 Cookie 绑定的 `X-CSRF-Token` 响应头和页面状态。请求不带查询参数和 Authorization。接口不创建或续期会话，响应禁止缓存。按 `X-Portal-Page` 请求头区分用途。

- `flow` 从预会话重新校验客户端、回调及入口，返回 `entry` 和 `next`。仅在 CONTINUE 时提供原站授权路径 `authorize`。
- `password` 区分 CHANGE_PASSWORD 和 SELF_PASSWORD，返回密码规则所需的 `account_type`。个人账号的 SELF_PASSWORD 另返回布尔值 password_set，区分首次设密与旧密码修改。只有强制改密提供重新登录的原授权路径。超级管理员禁止应用改密。
- `logout` 仅检查当前 SSO，不需要正在进行的授权事务。写操作仍由原接口校验 Origin 和 CSRF。

登录及确认成功后页面重新读取状态，核对轮换后的 CSRF 再续接。详见[页面和真实浏览器联测](../web/README.md#auth-portal)。

## Web 登录

业务 Portal 在同一登录预会话内向 `POST /api/auth/sms/send` 提交 `purpose=LOGIN` 和 `phone`，再向 `POST /api/auth/login/sms` 提交 `phone` 和六位字符串 `code`。发码返回 204，不查询手机号是否注册。核验成功后无账号返回 403 ACCESS_DENIED，无可用租户返回 403 NO_AVAILABLE_TENANT，不注册或接受邀请。验证码错误按标准化手机号及来源 IP 计入失败窗口。短信通道不可用返回 503，仍可向 `POST /api/auth/login` 提交 `identifier` 和 `password`。两种业务登录成功均返回 CONTINUE，沿用原授权回跳。

业务密码登录使用个人手机号，管理入口仅使用对应专用账号的用户名和密码。租户专用管理员直接进入唯一所属租户，不依赖业务订阅。多租户关联拒绝授权。确认接口仅兼容原预会话，仍须复核唯一租户及专用账号。请求必须携带服务端建立的短时授权预会话、同源 Origin 和会话绑定 CSRF。登录成功轮换 Cookie，并用响应头 `X-CSRF-Token` 提供新值。强制改密和待确认状态仅保存预会话，不创建 SSO。业务默认租户只作本次授权选择，最近租户在兑换成功时写入。

登录失败窗口默认 300 秒，每账号 5 次、每来源 IP 60 次；通过 `iam.login.window-seconds`、`iam.login.account-failures`、`iam.login.ip-failures` 配置正整数。成功不消耗或清空失败额度。同一账号或来源 IP 的摘要主体在 5 分钟内收到 3 次 429 时输出脱敏告警，按主体在 10 分钟内合并；告警故障保留原 429。计数键使用外置 `IAM_JWK_KEK` 经带用途前缀的 HMAC 摘要，不保存登录标识或 IP 明文；多实例须使用相同配置。轮换 KEK 会使已有失败窗口的摘要失去匹配，应在运维窗口评估。

登录限流默认使用连接对端。单层 Nginx 部署按[来源 IP 配置与核验步骤](../deploy/README.md#单层-nginx-的登录限流)设置 `iam.login.trusted-proxies`，白名单默认为空。登录、确认、改密与切换只接受单份 UTF-8 JSON 对象，拒绝重复字段或尾随正文。登录在轮换 Cookie 前检查是否能返回 UTF-8 JSON。

## 本人改密与全局退出

- 首次设置密码时，无密码个人账号通过有效 SSO 向 `POST /api/auth/sms/send` 仅提交 `purpose=SET_PASSWORD`，再向 `POST /api/auth/password/set` 提交 `code` 和 `new_password`。服务端根据会话取号。已设密本人再次设置返回 409，已撤销的旧会话返回 401。
- 找回密码时，从业务登录预会话提交 `purpose=RESET_PASSWORD` 和 `phone` 发码。向 `POST /api/auth/password/reset-by-sms` 提交 `phone`、`code` 和 `new_password`。核验后仅允许已设密且有效的个人账号重设密码，重复消费返回 401。
- 两个流程均校验同源和 CSRF，沿用个人账号密码策略、本人改密限额及全账号撤销流程。成功后返回 204 并清除 Portal Cookie，需要重新登录。管理账号不使用上述短信流程。

`POST /api/auth/change-password` 接受 AT，或 Portal SSO / 强制改密预会话与同源 CSRF。旧密码保留空白并按历史规则核验，新密码按实际账号类型校验。成功同事务更新密码、清除待改密标记、递增版本及撤销全部刷新会话、RT 和 SSO，保留微信绑定；返回 204，清理所携 Portal Cookie，要求重新登录。超级管理员禁止应用改密。默认按已认证账号限制每分钟 10 次请求。

处于强制改密状态时，新密码与当前凭证相同会返回 400 INVALID_REQUEST，保留待改密标记和已有会话。普通自助改密沿用原有密码策略。

`POST /api/auth/logout-all` 使用 Bearer AT 或经同源及 CSRF 校验的 Portal Cookie。两者同时出现时先核对 Cookie 的保护条件和账号归属。成功返回 204，携带 Portal 凭证时清理当前浏览器的 `__Host-iam`。BFF 仍须清理自己的会话和 Cookie。

在账号锁内，写保护前和提交前各复核来源。递增账号版本、撤销全账号刷新会话、RT 及 SSO、写入 Outbox 同事务完成。沿用账号停用的发布机制，提交后立即尝试发布账号和单条会话，多条会话由后台分批发布。即使会话键仍在排队，账号新版本或 BLOCKED 已使原 AT 失效。保护失败返回 503，保留 guard 供受控恢复。提交后发布失败由 Outbox 处理，避免重复递增。

扣减本人改密额度及核验旧密码前，先检查 AT 对应的实时会话和授权，或检查预会话绑定的账号版本和保护态。由已有 SSO 发起的改密还须复核原 SSO。复用 SSO 确认管理租户时保留原 Cookie 和绝对截止时间，只有重新通过密码认证的预会话可以在确认后创建 SSO。旧版未标识来源的预会话失效，需重新发起授权。

改密与登录分别统计重复限流。改密按账号摘要观察 5 分钟内的 3 次不同请求，10 分钟内合并重复告警。登录、租户确认和改密的拒绝审计使用稳定错误码，成功登录和确认记录已核实的租户。轮换预会话时沿用原剩余期限，创建 SSO 取得账号锁后再次检查预会话截止时间。

## SAS Web 授权与兑换

`GET /oauth2/authorize` 校验完整授权参数、登记的 Web 客户端、入口 scope 和精确回调。未认证时保存 5 分钟预会话并跳转 Portal；已有 SSO 时复查账号与当前入口授权。管理入口只复用匹配账号类型且标记为 PASSWORD 的 SSO，否则重新登录。管理强制改密完成前不签发授权码。SAS 负责授权码及 PKCE，授权码上下文经 JDBC 持久化，包含预分配 sid、账号版本及适用租户。

`POST /oauth2/token` 仅接受 Basic 机密客户端认证和契约规定的表单字段。授权码在状态锁和行锁内复核有效期、消费状态、归属、回调、原 SSO 和实时授权；会话创建、授权码消费、ID Token/AT 持久化及业务最近租户更新同事务提交。RT 只存独立摘要，SAS 表不保存 RT。兑换必含 ID Token 及原 nonce，刷新使用已实现的 RT 原子轮换及重放撤销；OAuth 错误包含 error 和稳定 code。

令牌请求在表单预检、Basic 认证、PKCE 或授权码归属检查时被拒绝，服务端在写出错误响应前用独立事务记录 `WEB_TOKEN`，目标固定为 `oauth2_token`，摘要只含稳定错误码。补记时不采信请求中的身份，不保存密钥、授权码、校验值或令牌。已有 `WEB_EXCHANGE` 或 `REFRESH` 审计的请求不重复记录。审计库不可用时保留原拒绝响应并记录脱敏错误。

授权入口在成功签码或业务拒绝时独立记录 `WEB_AUTHORIZE`，仅使用已核实的身份和租户。签码和兑换均在客户端共享锁内重新核对登记、回调白名单及适用的产品和订阅授权。签码时仅保存浏览器设备类别，兑换后沿用该类别，不保存原始 User-Agent。签名等待期间订阅截止会回滚兑换并返回 OAuth 错误。兑换与刷新响应中的 `expires_in` 为 AT 签发有效期，按 JWT 的 `exp - iat` 计算整秒数。实际授权截止仍由 `exp` 和实时状态约束。

签码仅使用 Portal SSO，关闭 SAS 额外的 Servlet 会话登记。授权参数名经解码校验后统一传给 SAS，回调及 ID Token 保留原 state 和 nonce。SAS 自行拒绝的授权也记录 WEB_AUTHORIZE。兑换在授权、偏好和 Outbox 写入后再次检查 AT 截止时间，到期则回滚。

## 本人上下文

业务 BFF 持当前 AT 请求 `GET /api/iam/me`。仅本人响应包含布尔值 `password_set`，无密码账号使用密码登录或凭旧密码改密均返回 401。IAM 在同一个只读快照内核对会话、账号、客户端、授权版本和订阅，按当前产品列出候选。当前租户取自当前会话，最近使用偏好只影响登录。每次打开切换入口重新请求，响应带 `Cache-Control: no-store`。租户管理仅列本人可管理租户，平台管理返回空列表及空当前租户。

`GET /api/iam/tenants/{tenant_id}/products` 和 `GET /api/iam/tenants/{tenant_id}/membership` 校验路径租户属于当前入口的本人候选，再返回有效产品或本人成员关系。成员称呼优先于全局展示名，手机号脱敏。

Portal 从业务或管理授权跳转进入。Cookie 查询只接受仍有效且已认证的授权预会话，按服务端保存的请求确定入口。待确认时当前租户为空，已建立或复用 SSO 时须同时通过原会话校验。仅有 SSO、未登录或待强制改密时拒绝查询。带 Authorization 头时只验证 AT，失败不会回退到 Cookie。

上述路径中的租户 UUID 必须小写并带连字符。本人查询因越权被拒绝时，在只读事务结束后独立记录 READ_CURRENT_IDENTITY，使用已核实的身份与固定资源名称。

## 主动切换业务租户

业务 Web 由 BFF 携当前 Bearer AT 调用 `POST /api/auth/switch-tenant`，请求体只含 `target_tenant_id`。账号、客户端、产品和授权范围均从已验证的业务会话取得。管理会话不能调用，Portal Cookie 不能代替 AT。

IAM 对来源和目标按统一顺序加锁，复查来源会话及版本。目标按租户、成员和当前产品订阅重新授权，签发时读取目标版本。新 sid、RT 摘要、状态补偿记录和当前产品的最近租户偏好一起提交。绝对截止时间沿用来源会话，空闲截止时间受其限制。原会话保持独立刷新和退出能力。成功响应含新 AT、RT、有效秒数、Bearer 类型、目标租户、目标 membership_id、membership_version 及固定为 false 的 tenant_fallback。来源失效返回 401，目标失权返回 403，失败保留原偏好。

## 企业邀请与默认 Web 入口

V10 为成员增加可空的本次邀请关联。V11 将所有历史单产品邀请迁至 iam_invitation_product，保留邀请 ID、凭证摘要和入企关联，未选产品的邀请不产生关联行，随后删除原单值列。升级前备份，停止旧实例，再执行迁移并同步发布服务、管理站和 Portal。不要让旧实例连接新表结构。创建请求接受 target_product_ids 数组，仍支持旧的单值字段，两者互斥。记录、预览及接受响应改为列表，旧页面须刷新。

V17 在产品表新增 default_web_client_id、entry_url。升级前记录各环境原有入口，执行迁移并同步发布服务和管理站后，由平台管理员在「产品目录 → 配置入口」逐项补录并核对邀请预览，再移除旧部署项。旧配置不会自动导入，服务不再读取部署中的入口映射。

新产品先创建，再在「OAuth 客户端」登记 Web 客户端。回到产品目录选择该产品的默认 Web 客户端，填写 HTTPS 产品入口地址并保存，后续预览和接受立即生效。选择「不配置入口」保存可同时清空两项。替换客户端回调后须复核入口。

入口须与一个回调同源，不含用户信息、查询串或片段，不能直接指向回调。无需为每个租户单独配置。入口缺失时仍可入企，仅该产品标为 UNAVAILABLE。Portal 路由为 /invite，用户确认后从成功页逐项点击进入。邀请链接由管理员手动分享。管理写入每位管理员每分钟 30 次，确认每分钟每个会话 20 次、每 IP 120 次。邀请预会话和产品接续各有效 5 分钟。接入细节见[定向邀请接续](../docs/iam-cross-language-integration-guide.md#定向邀请接续)。

## V12 至 V15 成员关系升级

四个增量只能在共同维护窗口依次升级。基线 [iam-v1.sql](../docs/iam-v1.sql) 用于结构核对。真实升级使用 Flyway，禁止直接导入基线。

**V12** 保留旧唯一性和两处外键。旧租户会话无法确定任期，全部撤销并登记清理，绝不能从当前成员或邀请反推历史。平台会话、SSO、已有归档、密码及微信绑定保留。偏好绑定原成员行，包含已移除行，仅用于排序。

**V13** 验证原偏好三列映射，先建立并验证会话、偏好的三列外键，再移除两处旧外键及账号企业唯一约束。部分唯一索引只允许一条未移除关系。**V14** 验证平台会话不带关系，租户会话缺关系时只能已撤销。禁止旧进程继续写入、重用旧授权码或接续上下文。

**仅 V1 旧测试环境** 在 V15 升级后、开放写入前确认 `SELECT count(*) FROM iam_tenant_subscription WHERE roster_version <> 1` 与 `SELECT count(*) FROM iam_product_admin` 均为零。核对订阅与关系复合外键、撤销人和时间约束、product_admin_member 局部索引。首次授权后核对人员与名单版本均为 2，撤销后核对下一次按关系核验为 false。不得用旧库覆盖已提交的授权或任期变更。

**调用方切换**　管理端 GET /members 获取关系、版本及候选标志。PATCH 和 DELETE 使用 /api/admin/tenants/{tenant_id}/memberships/{membership_id}?expected_version=版本。清理旧静态资源，旧页面须刷新后人工重试。业务 AT 在原 membership_version 基础上增加 membership_id，业务响应必含二者，管理响应保持原形状，租户管理 AT 保留原版本。更新 ACL，业务成员键为 `iam:membership:{A}:{T}:{M}`，回源增加 membershipId，见[固定样例](../deploy/clients/store-copilot/identity.example.json)。放行前须确认全部业务消费者同步，M2 联撤、按关系核验和接续依据齐备，并通过隔离联验。

1. 在空库、与部署库同版本的隔离副本分别演练。先核对 PostgreSQL 16、迁移权限、Flyway V1 至 V11 成功历史（含 Java V8）及外部依赖。保存一致备份和对应密钥版本，在独立数据库完整恢复并核对下列结果，记录恢复时间、行数与迁移锁等待。恢复未经验证时禁止升级。
2. 关闭签发、邀请和管理写入，排空旧请求、旧消费端、guard 和 Outbox，停旧节点后复查。残留保护先用旧版运维流程核实和恢复，禁止手删。发现孤儿、重复关系、租户专用管理员异常、约束漂移、未确认的外部依赖或未完成补偿时停止。
3. 只用 Flyway 升级。核对前后业务行数、旧 RT 全家族撤销、平台会话和 SSO 未变、偏好指向原行、旧归档关系为空。每个旧租户 sid 的 Outbox 任务原子删除状态键和读标记，Redis 出错保留重试，完成前跳过归档。复核清除、归档和重新登录后才能按完整切换计划放行。
4. 开放写入前失败时隔离新版，恢复一致备份，重新失效受影响凭证和缓存。多任期写入后只向前修复或使用兼容构建，禁止压平历史。

在演练库执行以下只读预检，保存脱敏结果。成员原唯一约束为 iam_account_tenant_account_id_tenant_id_key，引用它的外键来自 iam_recent_tenant 和 iam_refresh_session。

```sql
SELECT version, type, success FROM flyway_schema_history ORDER BY installed_rank;
SELECT conrelid::regclass, conname, pg_get_constraintdef(oid) FROM pg_constraint
WHERE conrelid='iam_account_tenant'::regclass OR confrelid='iam_account_tenant'::regclass;
SELECT tablename,indexdef FROM pg_indexes WHERE schemaname=current_schema()
  AND tablename IN ('iam_account_tenant','iam_recent_tenant','iam_refresh_session');
SELECT DISTINCT view_schema,view_name FROM information_schema.view_table_usage
WHERE table_schema=current_schema() AND table_name IN ('iam_account_tenant','iam_recent_tenant',
  'iam_refresh_session','iam_refresh_session_archive','iam_audit_log');
SELECT tenant_id,status,count(*),count(DISTINCT account_id) FROM iam_account_tenant GROUP BY 1,2;
SELECT tenant_id,status,count(*) FROM iam_tenant_invitation GROUP BY 1,2;
SELECT tenant_id,status,count(*) FROM iam_tenant_subscription GROUP BY 1,2;
SELECT tenant_id,status,count(*),count(*) FILTER (WHERE idle_expires_at>now())
FROM iam_refresh_session GROUP BY 1,2;
SELECT tenant_id,count(*) FROM iam_recent_tenant GROUP BY 1;
SELECT (SELECT count(*) FROM iam_auth_state_guard), (SELECT count(*) FROM iam_auth_state_outbox);
SELECT t.tenant_id FROM iam_tenant t LEFT JOIN iam_account_tenant m USING(tenant_id)
LEFT JOIN iam_account a USING(account_id) GROUP BY t.tenant_id
HAVING count(*) FILTER (WHERE a.account_type='TENANT_ADMIN' AND m.iam_role='TENANT_ADMIN'
                        AND m.status='ACTIVE' AND a.status='ACTIVE')<>1;
SELECT account_id,tenant_id FROM iam_account_tenant GROUP BY 1,2 HAVING count(*)>1;
SELECT count(*) FROM iam_recent_tenant LEFT JOIN iam_account_tenant m USING(account_id,tenant_id)
WHERE m.id IS NULL;
```

升级后复查以下结果。第一项应有三条已验证约束，后两项均为零。再按旧租户 sid 清单比对 RT 家族、缓存清除及 Outbox 消退，验证旧关系写入 409 和重新登录后新关系键生效。

```sql
SELECT conname, convalidated FROM pg_constraint
WHERE connamespace=current_schema()::regnamespace
  AND conname IN ('recent_membership_fk','refresh_membership_fk','refresh_session_membership_scope');
SELECT count(*) FROM iam_refresh_session
WHERE (tenant_id IS NULL AND membership_id IS NOT NULL)
   OR (tenant_id IS NOT NULL AND membership_id IS NULL AND status<>'REVOKED');
SELECT count(*) FROM (
    SELECT account_id,tenant_id FROM iam_account_tenant WHERE status<>'REMOVED'
    GROUP BY account_id,tenant_id HAVING count(*)>1
) duplicate_current;
```

## 微信内网服务与 V16 升级（WX-02）

部署先应用 `V16__wechat_binding_snapshot.sql`。在维护窗口确认 DDL 锁等待，开放写入前检查 `iam_refresh_session.wechat_binding_id` 为可空 UUID，约束 `refresh_wechat_binding_scope` 已验证，旧会话均为空。新小程序首绑和登录保存本次身份行 ID。切企保留来源值，刷新不改，旧会话可继续登录态业务。解绑不抹除原快照，历史空值只能通过新的真实微信登录取得快照。归档不保留绑定。回退先停后台调用、撤销授权，保留新列及已有数据，旧服务按旧列集写入。重新启用时不回填历史绑定。

- 按[内网模板](../deploy/clients/store-copilot/internal.yml.example)分别登记 store-api 与 store-worker，使用不同叶证书、私钥和独立来源清单。C07 仅识别 store-worker。按 `iam.internal.wechat.store-worker.token` 和 `iam.internal.wechat.store-worker.recipient` 分配 `clients`、`per-minute`、`concurrency` 及 `timeout`。两个客户端列表均缺省为空（403）。已有授权但没有每分钟容量时该操作 503。两项中任一独立撤权时删除该配置块并在所有内网实例滚动更新。证书轮换按同一服务、同一产品追加登记，确认新证书后移除旧指纹。认证回源、verify 和目录额度独立。
- 按服务及操作共享 60 秒 Redis 计数，超额 429 携带 Retry-After。工作线程按实例、操作独立，无排队，每项默认 2 个，默认等待 2500ms（有效范围 1ms–60s），从解析后提交工作起算。饱和或超时返回 503。取消后驱动若仍在执行则继续占用原名额。连接、读写、Redis、微信和端到端超时需另行配置。给认证和审计预留 Tomcat 与 Hikari 余量。生产证书和预算在 WX-05 验证。
- `iam.wechat.internal.duration` 按操作和结果记录耗时，`iam.wechat.internal.active` 观察两组工作线程。审计以 request_id 关联服务、操作、产品和结果。关闭请求正文、出站 URL、SQL 绑定参数及响应的采集。仅按[交接说明](../docs/store-copilot-integration.md#工单-26-微信后台服务)处理敏感值。微信上游配置沿用 WX-01。
- 隔离环境使用 `mvn -f server/pom.xml -Pintegration -Dtest=WechatServiceAccessTest,LogRedactorTest -Dit.test=InternalWechatIT verify`。IW4 用本地微信替身，预热 5 次后对照各 100 次首绑，混合组并发两路各 200 次内网请求。输出 P95/P99 毫秒、最大忙线程数、连接使用与等待采样。仅为回归数据。
