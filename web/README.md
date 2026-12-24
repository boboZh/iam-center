# IAM 前端工作区

使用 Node.js 22.12+ 和 npm。在 web 目录执行 `npm ci`，然后在两个终端分别启动应用。默认配置可直接使用。

| 应用 | 开发命令 | 本地地址 | 单独构建 | 部署目录 |
| --- | --- | --- | --- | --- |
| 统一认证门户 | `npm run dev:portal` | http://localhost:5173 | `npm run build:portal` | apps/portal/dist |
| 公共管理平台 | `npm run dev:admin` | http://localhost:5174 | `npm run build:admin` | apps/admin/dist |

`npm run typecheck` 检查两站类型，`npm run build` 依次检查并构建两站。部署使用[双域名网关](../deploy/README.md)，两个应用分别占用独立站点根路径。开发端口仅用于静态预览，真实登录使用 HTTPS 网关和对应的 `IAM_ISSUER`。

各应用可在自己的目录将 .env.example 复制为 .env.local 修改站点标题，修改后重启或重新构建。Portal 仅暴露 VITE_PORTAL_ 前缀，Admin 仅暴露 VITE_ADMIN_ 前缀。变量会进入浏览器，禁止存放客户端密钥或其他凭证。

## Auth Portal

从已登记客户端发起的 `/oauth2/authorize` 进入。直接访问 `/login` 不会创建授权事务。入口及下一步由服务端预会话决定，浏览器不接收客户端密钥、AT 或 RT。构建使用本地青楚字标和小青标准半身图。

| 页面 | 行为 |
| --- | --- |
| `/login` | 业务入口使用手机号，平台和租户管理入口支持用户名或手机号。登录后按 `next` 继续。 |
| `/change-password` | 支持管理员强制改密和已建立 SSO 后的自助改密。成功后全部会话失效，强制改密可继续原授权请求重新登录，自助改密从原应用重新进入。 |
| `/select-tenant` | 仅在租户管理确认阶段从 `/api/iam/me` 读取候选，提交所选 `tenant_id`。 |
| `/oauth/callback` | 授权续接过渡页。仅向本站 SAS 恢复原请求，由 SAS 向已登记的客户端回调发送授权码。 |
| `/forbidden`、`/denied` | 分别提示没有可用租户、授权导航被拒绝。Nginx 为顶层浏览器导航展示 403 页面，接口请求仍返回 JSON。 |
| `/logout` | 单次退出后由应用顶层导航至此。用户确认后同源 POST 清当前 SSO，成功后停留在完成页。刷新不重复提交，不自动登录。 |

在 `web` 目录运行前端检查。

```sh
npm run build:portal
node --experimental-strip-types --test apps/portal/tests/*.test.mjs
```

真实联测另需 Docker、Java 21、Maven、Nginx、OpenSSL、Chrome 和 Node.js 可解析的 `playwright` 模块。模块可通过 `NODE_PATH` 指向本地测试工具目录。确保 Maven 子进程的 PATH 使用 Node.js 22.12+。先构建 Portal，再在 `server` 目录运行以下命令。

```sh
mvn -Pintegration -Dit.test=PortalContextIT,PortalBrowserE2E verify
```

`PortalBrowserE2E` 单独指定时才运行。测试使用临时 HTTPS 证书、仓库网关配置、真实 Spring Boot 和隔离的 PostgreSQL、Redis。Chrome 只解析测试 Portal 域名。回跳验证到 SAS 的 302 和原 state，不访问外部应用或模拟 BFF。可将 `PORTAL_SCREENSHOTS` 指向已有的空目录保存无凭证截图。

## 公共管理平台

当前为预览页。待 3.6 的真实 BFF 实现并验证后，再接入登录、管理和退出。

管理端已提供 [租户编码校验和账号预览](apps/admin/src/tenantCode.ts)。在 web 目录执行 `node --experimental-strip-types --test apps/admin/tests/tenantCode.test.mjs` 验证。后续[创建表单](../docs/iam-v1-business-flows.md#租户和初始管理员)要求平台管理员填写名称与编码，实时预览只读管理员用户名，失焦时通过 BFF 预查可用性。

- Admin 提供 /platform、/tenant。后续仅通过同源 /bff/admin/ 接入管理服务。
