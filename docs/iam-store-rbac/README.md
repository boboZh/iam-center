# IAM Center · 成员关系与产品管理员

**2026-12-28 工单 26**　[微信订阅消息实现方案](../../../integration/docs/iam-store-rbac/08-wechat-subscription.md) · [C07](../../../integration/docs/iam-store-rbac/02-identity-contract.md) · [WX-01、WX-02](04-development-plan.md) · [WX-05 验收](../../../integration/docs/iam-store-rbac/05-integration-acceptance.md)。以下 M0 状态为历史基线，实际进度见[开发进度](../../roadmap.md)。

2026-12-27，M0 设计冻结稿。所有目标字段、路由、迁移名和测试增量均待实施。本文档不构成上线或测试通过证明。

| 开发入口 | 用途 |
|---|---|
| [技术设计](01-technical-design.md) | 核对现状、业务规则、Java 调用链、前端及并发顺序 |
| [数据库设计](02-database-design.md) | 对照物理结构、升级预检与回退条件 |
| [接口设计](03-api-design.md) | IAM 管理 API 和内部实现落点 |
| [开发计划](04-development-plan.md) | 从 M1-S01 开始，每个任务单独开发、测试及审查 |
| [测试计划](05-test-plan.md) | 查看新用例、原验收编号、命令和联调前提 |
| [跨项目身份契约](../../../integration/docs/iam-store-rbac/02-identity-contract.md) | 业务签发、缓存、回源、服务间字段和错误的唯一目标定义 |
| [总计划](../../../integration/docs/iam-store-rbac/04-development-plan.md) · [联合验收](../../../integration/docs/iam-store-rbac/05-integration-acceptance.md) | 接入顺序和跨仓验证 |

## 采用的版本

1. [2026-12-27 决策](../../../store-copilot/docs/open-questions.md)、[IAM-01 至 IAM-18](../../../store-copilot/docs/product-admin-changes.md)、[R1 至 R10](../../../store-copilot/docs/store-rbac-requirements.md)优先。原 [Q13](../open-questions.md) 的关系识别由本次决定解决。SC-23、SC-24 已取消，不提供离企事件、定时对账、主动离职提醒或交接回执。IAM 不保存业务角色。
2. [邀请专项](../../企业邀请与双方式登录开发计划.md)、[IAM 决策 Q1 至 Q14](../open-questions.md)及[进度](../../roadmap.md)中「客户端注册与业务登录决策」「租户编码决策」继续适用。平台、租户专用账号与个人账号分离。个人无密码入企，管理入口保留初始密码及强制改密。每租户一名专用管理员与每产品多名个人管理员并存。
3. [原计划](../../plan.md)的直接添加、个人初始密码、软删重用原行及凭账号企业建档等旧描述均不沿用。[现行 OpenAPI](../openapi-v1.yaml)、[DDL](../iam-v1.sql)、[接入说明](../store-copilot-integration.md)、[跨语言规范](../iam-cross-language-integration-guide.md)仍描述现行系统，正式文件留待实施任务同步。
4. 以工作树为基线，含未提交的 V11、邀请和登录改动。不得假定 IAM 为空。开发前重读 [AGENTS.md](../../AGENTS.md)，核实现场迁移版本和最新工作树。仅把实际完成和已验证的结果按时间倒序记入 roadmap.md。
