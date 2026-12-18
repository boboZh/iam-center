# IAM Center 后端

使用 JDK 21 和 Maven 3.9 构建。Maven 命令在 `server/` 下执行。

## 构建与验证

```sh
mvn clean verify
mvn -Pintegration clean verify
```

第一条命令运行应用上下文、OIDC 发现、OpenAPI、指标和架构测试，生成可执行 JAR，无需外部服务。第二条命令额外通过 Testcontainers 启动 PostgreSQL 16 和 Redis 7，需要可用的 Docker。集成测试使用临时容器的连接信息。

新增容器集成测试时，在 `src/test/java` 下创建以 `IT` 结尾的测试类，继承 `com.iam.support.ContainerIntegrationTest`。基类为每个测试类启动随机端口的应用和独立的容器，同一类的方法共享数据。使用 JUnit 5 的 `@Test`，按需注入 `TestRestTemplate` 等 Spring Bean。无需启动 Compose。启用 `integration` 时，找不到集成测试或 Docker 不可用都会导致构建失败。

[GitHub Actions](../.github/workflows/ci.yml) 在推送、拉取请求或手动触发时并行执行后端完整验证和前端双站构建。`InfrastructureIT` 检查 Flyway 历史表、Redis 读写及两个健康指标，验证匿名访问 `/actuator/health` 返回 HTTP 200 且仅含 `{"status":"UP"}`，访问指标与 OpenAPI 则返回 401。

## 使用 Docker Compose 启动本地环境

先启动 Docker，在仓库根目录执行以下命令。首次启动需要 OpenSSL 生成随机密码。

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

## OAuth 客户端配置

按使用方选择 [配置模板](../deploy/clients/)，分别注入对应进程。模板中的空值需要在部署时填写，禁止将填好的密钥提交到仓库或传给前端构建工具。

| 使用方 | 公开标识 | 服务端密钥 |
| --- | --- | --- |
| [管理端 BFF](../deploy/clients/admin-bff/.env.example) | 代码固定为 `iam-admin-web`，仅系统引导器可预置 | `IAM_ADMIN_BFF_CLIENT_SECRET`，本地可追加到启动脚本生成的根目录 `.env` |
| [业务 WEB BFF](../deploy/clients/web-bff/.env.example) | `IAM_CLIENT_ID` | `IAM_BFF_CLIENT_SECRET`，仅注入该业务的 BFF |
| [微信小程序](../deploy/clients/mini/.env.example) | `IAM_CLIENT_ID` | 不签发 IAM 客户端密钥，微信 AppSecret 仅由服务端按引用读取 |

业务登记请求不得指定 `client_id` 或 `client_secret`。每个客户端分别使用 IAM 返回的 `client.client_id`。启停、替换配置和轮换密钥时保留原标识。业务 WEB 的 `client_secret` 仅在登记或轮换成功时展示一次，轮换后更新对应 BFF 的密钥。

当前骨架提供业务标识生成方法和管理端 BFF 配置读取。管理端未配置密钥时仍可启动，读取密钥时会报错。系统引导、业务登记与轮换接口尚未实现。

## 工程约定

- 入口是 `com.iam.IamApplication`。各领域职责见对应的 `package-info.java`。业务代码通过构造器注入 UTC `Clock`。
- 读取当前时间使用 `Instant.now(clock)` 或 `LocalDateTime.now(clock)`。仅 `ClockConfiguration` 创建系统时钟。测试可将 `com.iam.support.AdjustableClock` 注册为首选 Bean，通过 `advance(Duration)` 推进时间，示例见 `ClockConfigurationTest`。每个测试应从独立的初始时间开始。
- ArchUnit 检查顶层领域包之间无循环依赖，`common` 不依赖其他领域，其他领域不反向依赖 `admin` 管理入口。
- MyBatis 自动扫描 `com.iam` 下带 `@Mapper` 的接口。Flyway 在启动时扫描 `src/main/resources/db/migration/`。`V1__init_core_tables.sql` 用于空库初始化，创建 2 个共用域和 13 张核心表，覆盖账号、租户、成员、产品、订阅、最近租户、外部身份、SAS 授权、客户端配置和刷新会话及令牌。已应用的迁移应保持不变，后续变更使用新版本脚本。
- 默认配置保护 `/v3/api-docs`、`/swagger-ui.html` 和 `/actuator/metrics`。当前没有预置登录账号，`IamApplicationTest` 使用模拟认证验证文档与指标。
- Spring Authorization Server 使用 Spring Boot 自动配置。注册客户端后启用授权服务器端点。测试中通过 `spring.security.oauth2.authorizationserver.client` 注册临时客户端，验证 `/.well-known/openid-configuration`。正式客户端、登录流程与持久化签名密钥留待后续实现。

## 租户编码

平台管理员手填编码。[TenantCodeService](src/main/java/com/iam/tenant/TenantCodeService.java) 的 `check` 归一化后查询编码及派生用户名，包含停用记录。创建事务内调用 `requireAvailable` 复查，仍须捕获这两项唯一约束冲突并回滚，返回 409。详见[创建流程](../docs/iam-v1-business-flows.md#租户和初始管理员)。当前仅实现校验和查重，HTTP 入口及创建事务待接入。
