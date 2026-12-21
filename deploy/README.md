# IAM 本地部署

仓库根目录执行 `./deploy/up.sh`，默认仅启动 PostgreSQL 16 和 Redis 7。数据卷、密码变更与后端启动见[后端说明](../server/README.md)。已有环境保留原有 `.env`。不要把空模板直接复制到已有环境。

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

## 配置边界

[空模板](.env.example)列出基础服务和预留变量。启动脚本新建 `.env` 时还会生成 IAM 引导凭证并写入管理端回调地址。旧环境补填和密码编码要求见[首次引导](../server/README.md#首次引导)。Compose 按服务注入，Nginx 仅挂载证书、配置和静态产物。FORM 业务端只领取 `FORM_AUTH_READER_PASSWORD`，新增产品须单独分配账号、随机密码及对应订阅后缀，并同步扩展 ACL 渲染和测试。

以下变量为后续业务实现预留，当前模板不执行解密或认证。由部署环境单独注入 IAM 进程，不传给前端构建工具。

| 变量 | 用途 |
| --- | --- |
| `IAM_JWK_KEK_FILE` | 仓库外只读密钥文件的绝对路径，限制为 IAM 进程可读 |
| `WECHAT_REPORT_APP_SECRET` | 示例小程序 AppSecret，客户端元数据只存变量名 |
| `IAM_INTERNAL_FORM_SECRET` | FORM 与 IAM 间的独立内部服务凭证，按产品隔离 |

各端独立配置见 [clients](clients/)。禁止把真实凭证填入跟踪的示例文件。

## 回归测试

在仓库根目录运行。ACL 测试使用 Redis 7 和 redis-cli，网关测试使用 Python 3、Nginx、curl 和 OpenSSL 3。均使用临时目录，无需启动项目容器。

```sh
sh deploy/tests/up_test.sh
sh deploy/tests/acl_test.sh
python3 deploy/tests/gateway_test.py
docker compose --profile gateway config -q
```
