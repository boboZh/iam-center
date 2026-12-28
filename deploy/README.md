# IAM 本地部署

仓库根目录执行 `./deploy/up.sh`，默认仅启动 PostgreSQL 16 和 Redis 7。数据卷、密码变更与后端启动见[后端说明](../server/README.md)。已有环境保留原有 `.env`。不要把空模板直接复制到已有环境。

## 本地接口文档

在已有根目录 `.env` 的环境中运行以下命令。Compose 解析配置时仍会检查数据库和 Redis 的必填变量，显式指定服务名可以只启动文档容器。

```sh
docker compose --profile docs up -d --wait swagger-ui scalar
```

打开 [Swagger UI](http://127.0.0.1:8088/) 或 [Scalar](http://127.0.0.1:8089/)。两个服务仅监听本机回环地址，只读挂载同一份 [OpenAPI 契约](../docs/openapi-v1.yaml)，关闭在线调试。页面包含内部协同接口，无需启动 IAM 后端。接口实现进度见 [roadmap.md](../roadmap.md)。

契约更新后若刷新页面仍显示旧内容，运行 `docker compose --profile docs up -d --wait --force-recreate swagger-ui scalar` 重新挂载文件。仅停止文档服务时运行 `docker compose --profile docs stop swagger-ui scalar`。

## HTTPS 双入口

以下命令以 Docker Desktop、本机 8080 端口的 Spring Boot 和 OpenSSL 3 为例。先准备两个前端构建目录 `web/apps/portal/dist` 和 `web/apps/admin/dist`，分别包含自己的 `index.html`。在仓库根目录运行 `cd web && npm ci && npm run build` 后返回根目录，详见 [前端说明](../web/README.md)。只在首次本地调试时生成自签证书。

```sh
mkdir -p deploy/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -subj '/CN=auth.iam.test' -addext 'subjectAltName=DNS:auth.iam.test,DNS:admin.iam.test' \
  -keyout deploy/tls/privkey.pem -out deploy/tls/fullchain.pem
docker compose --profile gateway up -d --wait nginx
docker compose exec nginx nginx -t
curl --cacert deploy/tls/fullchain.pem --resolve auth.iam.test:8443:127.0.0.1 https://auth.iam.test:8443/
curl --cacert deploy/tls/fullchain.pem --resolve admin.iam.test:8443:127.0.0.1 https://admin.iam.test:8443/
```

浏览器调试时将两个域名解析到 127.0.0.1 并使用本地受信证书。网关仅绑定回环地址。后端需允许 Docker 通过 `host.docker.internal:8080` 访问。更换域名或端口时同步调整 Compose、证书、Nginx 的 server_name 和转发头、客户端回调及签发者地址。仅在可信代理边界内解析转发头。

- `auth.iam.test` 提供 Portal、OAuth2、发现文档和认证、身份接口。
- `admin.iam.test` 提供管理页面与同源 `/bff/admin/`。管理 API 由 BFF 在服务端调用。两站均不代理内部接口及 Actuator。
- 各站会话由后端签发，使用 Secure、HttpOnly 和适当的 SameSite，不设置父域 Domain。网关访问日志省略查询参数。

### 单层 Nginx 的登录限流

可信代理指直接连接 IAM、并用客户端实际来源覆盖 `X-Real-IP` 的 Nginx。`nginx/https.inc` 已设置 `proxy_set_header X-Real-IP $remote_addr`。默认白名单为空，IAM 按连接对端统计登录失败，忽略请求自带的来源头。多用户经同一网关登录前，按以下步骤配置。

1. 在测试环境发起一次登录，用请求 ID 对照 IAM 的 `iam_audit_log.ip` 与网关到后端的出口地址。审计字段记录连接对端。确认这个地址只有该网关能使用，限制后端端口的直连访问。Docker Desktop 转发、共享 NAT 或回环地址可能混入其他进程，无法区分时保持白名单为空，为网关提供专用出口后再配置。
2. 在 **IAM 进程**的环境中设置 `IAM_LOGIN_TRUSTED_PROXIES=10.0.0.8` 并重启应用。请替换为上一步确认的地址。多个并列的网关实例用英文逗号分隔，只填精确的 IP 地址。保持 Spring 全局转发头解析关闭。仅密码登录的来源限流与重复限流告警使用该配置，内部接口不变。
3. 核对网关日志能看到两个不同的测试来源。隔离环境下可将 `iam.login.ip-failures` 暂设为 2，保持账号阈值为 5。来源 A 两次失败后，再登录应返回 429 和 `Retry-After`。来源 B 用同一测试账号的正确密码应能登录。每次按正常授权流程建立预会话。确认客户端自带的 `X-Real-IP` 被网关覆盖，未列入白名单的直连请求不能用该头改变额度。完成后恢复限额。

受信代理必须传一个合法的 `X-Real-IP`，缺失、多值或非法时返回 400。账号维度仍跨 IP 累计。多层代理和经同一公网地址出网的用户需要单独评估，当前实现不解析 `X-Forwarded-For` 链。

## 配置边界

[空模板](.env.example)列出基础服务和预留变量。启动脚本新建 `.env` 时还会生成 IAM 引导凭证并写入管理端回调地址。旧环境补填和密码编码要求见[首次引导](../server/README.md#首次引导)。Compose 按服务注入，Nginx 仅挂载证书、配置和静态产物。FORM 业务端只领取 `FORM_AUTH_READER_PASSWORD`，其他产品在根目录 .env 设置 `IAM_AUTH_READER_<产品码>_PASSWORD`，值用 `openssl rand -hex 32` 独立生成。up.sh 为每个产品生成 `<小写产品码>_auth_reader`，只读该产品订阅后缀及其余四类键。ACL 变化会重建 Redis，请在部署窗口执行。详见[智能填报配置和联验步骤](../docs/store-copilot-integration.md)。

WX-01 复用 IAM 私有 Redis 用户及现有脚本权限。`iam:wechat:token:{摘要}`、同前缀的 `:lease`、`:cooldown` 均须有 TTL，仅 IAM 可读写。保持产品读者五类键的范围。无需扩权或重建 Redis。部署前运行 `sh deploy/tests/acl_test.sh` 核对两类产品读者，检查[共享微信调用凭据配置](../server/README.md#共享微信调用凭据wx-01)和各副本主密钥版本。

以下配置单独注入 IAM 进程，不传给前端构建工具。

| 变量 | 用途 |
| --- | --- |
| `IAM_JWK_KEK_FILE` | 仓库外只读密钥文件的绝对路径，限制为 IAM 进程可读 |
| `IAM_WECHAT_KEK` | 微信登记及共享调用凭据加密主密钥，所有实例一致，独立生成并安全备份。升级时须保留旧白名单和引用值直到 V8 成功，见[迁移及轮换](../server/README.md#微信登录配置与手机号核验) |
| `iam.internal.wechat.store-worker` | 仅内网实例按操作分配客户端、每分钟容量、并发及超时。默认关闭，详见[双服务登记](clients/store-copilot/README.md#wx-02-双服务登记) |
| `iam.internal.services` | 内网实例使用服务证书、产品和直连来源登记，见[内网配置示例](clients/store-copilot/internal.yml.example) |

各端独立配置见 [clients](clients/)。禁止把真实凭证填入跟踪的示例文件。

## 回归测试

在仓库根目录运行。ACL 测试使用 Redis 7 和 redis-cli，网关测试使用 Python 3、Nginx、curl 和 OpenSSL 3。均使用临时目录，无需启动项目容器。

```sh
sh deploy/tests/up_test.sh
sh deploy/tests/acl_test.sh
python3 deploy/tests/gateway_test.py
docker compose --profile gateway config -q
docker compose --profile docs config -q
```
