# IAM 前端工作区

使用 Node.js 22.12+ 和 npm。在 web 目录执行 `npm ci`，然后在两个终端分别启动应用。默认配置可直接使用。

| 应用 | 开发命令 | 本地地址 | 单独构建 | 部署目录 |
| --- | --- | --- | --- | --- |
| 统一认证门户 | `npm run dev:portal` | http://localhost:5173 | `npm run build:portal` | apps/portal/dist |
| 公共管理平台 | `npm run dev:admin` | http://localhost:5174 | `npm run build:admin` | apps/admin/dist |

两站开发和预览服务遇到端口占用时，都会从默认端口开始逐个递增，直到找到可用端口。请使用启动日志中显示的实际地址。

`npm run typecheck` 检查两站类型，`npm run build` 依次检查并构建两站。部署使用[双域名网关](../deploy/README.md)，两个应用分别占用独立站点根路径。

管理端 Vite 将 `/bff/admin/` 下的请求原样转发到 `http://127.0.0.1:8080`。若会话接口和后端的 `/.well-known/openid-configuration` 都返回 503，请检查 Spring Boot 启动环境中的 `IAM_ISSUER`。本地网关对应值为 `https://auth.iam.test:8443`。实际登录需从 `https://admin.iam.test:8443` 进入，localhost 开发地址与登记的管理端来源不同。

各应用可在自己的目录将 .env.example 复制为 .env.local 修改站点标题，修改后重启或重新构建。Portal 仅暴露 VITE_PORTAL_ 前缀，Admin 仅暴露 VITE_ADMIN_ 前缀。变量会进入浏览器，禁止存放客户端密钥或其他凭证。

## Auth Portal

从已登记客户端发起的 `/oauth2/authorize` 进入。直接访问 `/login` 不会创建授权事务。入口及下一步由服务端预会话决定，浏览器不接收客户端密钥、AT 或 RT。构建使用本地青楚字标和小青标准半身图。

| 页面 | 行为 |
| --- | --- |
| `/login` | 业务入口默认手机号和短信验证码，可切换密码登录或找回已有密码。平台和租户管理仅使用专用用户名和密码。登录后按 `next` 继续。 |
| `/invite` | 打开邀请后清除地址片段，预览后明确确认。支持本人免码或短信核验，预览各产品入口状态，确认后点击可用产品进入受邀企业。每个入口独立使用一次，5 分钟有效。 |
| `/change-password` | 支持管理员强制改密和已建立 SSO 后的自助改密。无密码个人账号核验本人手机号后可首次设密。成功后全部会话失效，强制改密可继续原授权请求重新登录，自助改密从原应用重新进入。 |
| `/select-tenant` | 仅在租户管理确认阶段从 `/api/iam/me` 读取候选，提交所选 `tenant_id`。 |
| `/oauth/callback` | 授权续接过渡页。仅向本站 SAS 恢复原请求，由 SAS 向已登记的客户端回调发送授权码。 |
| `/forbidden`、`/denied` | 分别提示没有可用租户、授权导航被拒绝。Nginx 为顶层浏览器导航展示 403 页面，接口请求仍返回 JSON。 |
| `/logout` | 单次退出后由应用顶层导航至此。用户确认后同源 POST 清当前 SSO，成功后停留在完成页。刷新不重复提交，不自动登录。 |

在 `web` 目录运行前端检查。

```sh
npm run build:portal
node --experimental-strip-types --test apps/portal/tests/*.test.mjs
```

真实联测另需 Docker、Java 21、Maven、Nginx、OpenSSL、Chrome 和 Node.js 可解析的 `playwright` 模块。模块可通过 `NODE_PATH` 指向本地测试工具目录。确保 Maven 子进程的 PATH 使用 Node.js 22.12+。先在 `web` 目录运行 `npm run build`。用 `node apps/portal/tests/pages.cjs` 和 `node apps/admin/tests/pages.cjs` 检查模拟响应下的页面行为。再在 `server` 目录运行以下命令。

```sh
mvn -Pintegration -Dit.test=PortalContextIT,AdminBffIT,PortalBrowserE2E verify
```

`PortalBrowserE2E` 单独指定时才运行。测试使用临时 HTTPS 证书、仓库网关配置、真实 Spring Boot 和隔离的 PostgreSQL、Redis。Chrome 将认证和管理域名指向临时网关。业务授权回跳验证到 SAS 的 302 和原 state，管理端则由真实 BFF 接收回调。

专项用例 `PortalBrowserE2E#adminInvitation` 使用管理站常规构建和两个 Chrome 会话。测试通过进程管道投递模拟短信，重发窗口在测试中缩短至 1 秒。产品入口和 BFF 由测试替身模拟，IAM 实际签发并兑换授权码。断言确认前无新账号、首次设密前无密码、定向进入受邀企业以及凭证版本递增。测试不访问公司短信或实际业务产品。

可将 `PORTAL_SCREENSHOTS` 和 `ADMIN_SCREENSHOTS` 分别指向已有的空目录保存页面截图。

## 公共管理平台

管理站点从同源 `/bff/admin/session` 读取登录状态和 CSRF 令牌。登录、平台操作、邀请和退出经同源 `/bff/admin/`。租户工作区的组织、角色和任职授权经同源 `/api/v2/`，每次验证管理会话与工作区。单次退出后跳转至 Portal 的 `/logout` 确认清理统一登录会话。

- `/platform` 按角色显示租户与订阅、产品、全局账号、OAuth 客户端、签名密钥、审计和授权状态运维。审计员仅能查看首页及审计。Outbox 重试和 Guard 恢复只向平台管理员及超级管理员开放，逐条二次确认。
- 编辑租户订阅时保留打开表单时的版本，开通新订阅使用版本 0。提交前重新读取列表，写入时由服务端复核版本。冲突后关闭旧表单并刷新订阅，请核对状态和有效期后重新操作。页面不会自动重试写入。
- `iam-admin-web` 在平台只读，回调地址和密钥由部署运维人员维护。业务客户端的注册与管理见[服务端说明](../server/README.md)。
- `/tenant` 管理当前企业的成员、邀请、组织和角色授权。支持企业内称呼编辑、禁用、恢复和移除。统一使用邀请流程，在成员管理页签多选有效订阅的产品或仅邀请入企，生成链接后复制并手动发送。仅建租时向平台管理员展示租户专用账号初始凭证。
- 管理端不再提供直接添加成员、员工初始密码或个人密码重置。员工通过 Portal 自助设密或找回，平台仍可核验重置租户专用账号密码。

在 `web` 目录执行 `node --experimental-strip-types --test apps/admin/tests/*.test.mjs` 验证[租户编码校验和账号预览](apps/admin/src/tenantCode.ts)。上述真实联测包含管理站点的 Chrome 场景，包括预查后编码冲突、创建租户、退出、专用管理员首次改密和邀请成员。

## 租户授权与受委派工作区

平台创建租户后先展示一次性凭证，关闭后可为返回的租户配置订阅，也可跳过。平台不指定人员。邀请默认选择可用产品，可全部取消。员工确认后逐项选择入口，某产品暂不可用时保留入企结果。

- 租户专用管理员在 `/tenant/org` 管理组织，在 `/tenant/roles` 从标准模板或自定义权限配置角色、查看全企持有人、设置可分配的业务角色。管理域不提供“仅本人”，既有此类授权仅供撤销或停用。业务产品保留该范围。
- 在 `/tenant/members` 的「归属与管辖」中选中成员，按产品域授予角色、收窄范围或撤销。停订后仍可撤权或停用。按影响预览核对受影响成员及重新登录要求。新版移除产品管理员名单入口。
- 受委派个人访问认证站 `/workspace`，使用个人密码、短信或有效本人会话，明确选择企业和管理角色。按当前权限显示组织与成员页。按角色查人只查询本人范围内的成员。权限变更要求重新登录时，核验本人身份后重新选择角色。

构建后在 web 下运行 `node apps/admin/tests/pages.cjs` 和 `node apps/portal/tests/pages.cjs`。真实双域联测见 `PortalBrowserE2E#adminWorkspace+delegateWorkspace`，覆盖创建、授予、持有人、撤销和个人工作区切换与恢复。
