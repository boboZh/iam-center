# IAM 前端工作区

使用 Node.js 22.12+ 和 npm。在 web 目录执行 `npm ci`，然后在两个终端分别启动应用。默认配置可直接使用。

| 应用 | 开发命令 | 本地地址 | 单独构建 | 部署目录 |
| --- | --- | --- | --- | --- |
| 统一认证门户 | `npm run dev:portal` | http://localhost:5173 | `npm run build:portal` | apps/portal/dist |
| 公共管理平台 | `npm run dev:admin` | http://localhost:5174 | `npm run build:admin` | apps/admin/dist |

`npm run typecheck` 检查两站类型，`npm run build` 依次检查并构建两站。共享导航与页面布局放在 packages/shared。部署使用[双域名网关](../deploy/README.md)，两个应用分别占用独立站点根路径。开发端口只用于页面预览，不提供 Cookie 域隔离。

各应用可在自己的目录将 .env.example 复制为 .env.local 修改站点标题，修改后重启或重新构建。Portal 仅暴露 VITE_PORTAL_ 前缀，Admin 仅暴露 VITE_ADMIN_ 前缀。变量会进入浏览器，禁止存放客户端密钥或其他凭证。

当前路径均为前端预览，未接入认证或管理接口。

管理端已提供 [租户编码校验和账号预览](apps/admin/src/tenantCode.ts)。在 web 目录执行 `node --experimental-strip-types --test apps/admin/tests/tenantCode.test.mjs` 验证。后续[创建表单](../docs/iam-v1-business-flows.md#租户和初始管理员)要求平台管理员填写名称与编码，实时预览只读管理员用户名，失焦时通过 BFF 预查可用性。

- Portal 提供 /login、/change-password、/select-tenant、/oauth/callback。选租户页预留给管理场景，业务登录自动进入可用租户。回跳页不处理授权码，也不作为 BFF 的回调地址。
- Admin 提供 /platform、/tenant。后续仅通过同源 /bff/admin/ 接入管理服务。
