# IAM 数据库目标与升级顺序

PostgreSQL 16。以下是增量设计，未执行 DDL。依据 [V1](../../server/src/main/resources/db/migration/V1__init_core_tables.sql)、[V2](../../server/src/main/resources/db/migration/V2__init_support_tables.sql)、[V4 至 V11](../../server/src/main/resources/db/migration) 与[当前基线](../iam-v1.sql)。V8 是 Java 迁移。工作树 V11 已将目标产品移至 iam_invitation_product，实际库须核实 Flyway 历史。下文版本号在实施前遇占用须顺延，不能重写已执行脚本。

## 1. 最终关系

```mermaid
erDiagram
    iam_account ||--o{ iam_account_tenant : "个人多次任职"
    iam_tenant ||--o{ iam_account_tenant : "企业成员"
    iam_tenant_invitation o|--o| iam_account_tenant : "加入来源"
    iam_tenant_invitation ||--o{ iam_invitation_product : "有序目标"
    iam_product ||--o{ iam_invitation_product : "指定产品"
    iam_tenant ||--o{ iam_tenant_subscription : "订阅"
    iam_product ||--o{ iam_tenant_subscription : "被订阅"
    iam_tenant_subscription ||--o{ iam_product_admin : "名单"
    iam_account_tenant ||--o{ iam_product_admin : "个人关系"
    iam_account_tenant o|--o{ iam_refresh_session : "平台会话除外"
    iam_account_tenant ||--o{ iam_recent_tenant : "最后成功偏好"
    iam_refresh_session ||--o{ iam_refresh_token : "轮换家族"
```

类型缩写 V 表示已有域 iam_version，底层 bigint，范围 1 至 9007199254740991。下文未标可空的目标字段均 NOT NULL。FK 默认 NO ACTION，历史行不级联删除。UUID 由服务端或数据库生成，关系 ID 永久不复用。

### 成员与邀请

| 表 | 字段、类型 | 约束与索引 |
|---|---|---|
| iam_account_tenant | id uuid PK 默认 gen_random_uuid()，account_id uuid，tenant_id uuid，member_name text 可空，status text，iam_role text，membership_version V 默认 1，joined_at timestamptz 默认 now()，removed_at timestamptz 可空，join_invitation_id uuid 可空 | 保留账号、租户及邀请 FK，保留 join_invitation_id UNIQUE。角色只取 MEMBER 或 TENANT_ADMIN，个人新行固定 MEMBER。状态 IN (ACTIVE,DISABLED,REMOVED)，REMOVED 当且仅当 removed_at 非空。增加 UNIQUE(id,account_id,tenant_id) 供三列复合 FK 引用。以部分唯一索引替换旧二列全量唯一 |
| iam_tenant_invitation | 保留 invitation_id uuid PK、tenant_id uuid、accepted_account_id uuid 可空、accepted_at timestamptz 可空、status text、phone text、token_hash text、expires_at timestamptz 等原字段 | 保留 PENDING 局部唯一和到期检查，已接受与当前加入通过本次关系的 join_invitation_id 单向连接，避免双向写依赖。历史已清空的来源保持未知 |
| iam_invitation_product | invitation_id uuid、product_id uuid、position int | 两 FK，PK(邀请,产品)，UNIQUE(邀请,位置)，位置大于零。无目标无行。禁止据此推导当前权限 |

```sql
-- 目标索引片段，必须先处理引用旧唯一性的外键
CREATE UNIQUE INDEX membership_one_current
    ON iam_account_tenant(account_id,tenant_id)
    WHERE status <> 'REMOVED';
CREATE INDEX membership_history
    ON iam_account_tenant(tenant_id,account_id,joined_at DESC,id DESC);
```

保留 membership_search 和 membership_order。未移除的 ACTIVE 与 DISABLED 共占一个名额。每次正式移除仅允许原行转成终态，禁止 restore、按账号更新历史、重置版本或清空原邀请依据。数据库 CHECK 无法约束前后状态，写服务用 id、账号、租户、未移除及预期版本作条件，受影响数必须为一，历史接口只读。专用管理员保护延续原建租事务与账号类型校验。旧个人角色字段不作管理授权。

### 会话与偏好

| 表 | 目标变更 | 约束与用途 |
|---|---|---|
| iam_refresh_session | 保留 session_id uuid PK、账号、租户、客户端、受众、四种版本、状态、有效期、撤销字段。新增 membership_id uuid 可空 | FK(membership_id,account_id,tenant_id) → iam_account_tenant(id,account_id,tenant_id)。保留 tenant 与 membership_version 同空检查。平台租户与关系均空，其余新会话必有关系。索引 (membership_id,status,session_id) WHERE membership_id IS NOT NULL |
| iam_refresh_token | 保留 token_hash text PK、session_id uuid FK、issued_at、expires_at、consumed_at、revoked_at | 通过 sid 唯一确定关系，不复制关系 ID。保留 rt_history 与 rt_current。撤销须更新整个家族并保留重放证据 |
| iam_recent_tenant | PK(account_id uuid,product_id uuid)，tenant_id uuid，新增 membership_id uuid，updated_at timestamptz | 原产品 FK 保留，改为同上三列 FK，按账号产品 UPSERT 同时更新企业及关系。新增索引 (membership_id)。偏好只排序，失效后按稳定顺序回退 |
| iam_refresh_session_archive | 原 session_id UUID 主键及会话摘要，新增 membership_id uuid 可空 | 历史摘要无可靠关系则保留空值，不建强 FK。RefreshSessionArchive 删除会话的 RETURNING 和 INSERT 同步增加字段。保留跳过待补偿会话和二次检查 |
| oauth2_authorization、iam_sso_session | SAS attributes 追加关系 ID 与版本，SSO 仍按账号 | SAS 表结构及禁止明文 RT 检查不变。不把全局 SSO 固定到企业，关系变化后重新选企校验 |

**旧会话例外。** 旧实现会原地恢复关系，不能以现行账号企业组合给所有历史会话补上任期。升级时撤销原租户会话及 RT。对无法证明任期的旧行允许 membership_id 为空且必须为 REVOKED。最终 CHECK 为 `(tenant_id IS NOT NULL OR membership_id IS NULL) AND (tenant_id IS NULL OR membership_id IS NOT NULL OR status='REVOKED')`。全新签发先建 ACTIVE，受该约束限制，严禁更新会话归属。缺关系的历史 sid 不回填新五态，回源归属核验失败。管理入口内部会话有租户则同样写关系。归档后不复用 sid。

**旧会话退场。** V12 对全部 tenant_id 非空、membership_id 为空且已撤销的旧会话（含本次新撤销）按 sid 幂等登记 session Outbox。AuthStateService.publishSession 在构造 sessionSnapshot 前分流，OutboxOperations.publish 对这类不可再激活的 sid 调用专用清除方法。以原子 Redis 操作删除该 sid 状态键及对应 iam:pending-read: 标记，旧回填失去 marker 即丢弃。清除成功或已不存在才按原 claim 确认出队，故障继续退避，绝不写 membershipId=null 快照。清理期间禁止归档，成功后按原流程归档。旧节点须已排空。RefreshTokenStore 在生成 keys 前拒绝这类 RT，AuthStateLookup 归属校验返回 404 AUTH_CONTEXT_NOT_FOUND。该分支不适用于 tenant_id 为空的平台会话，后者保留原处理。

### 管理员与审计

```sql
-- M2-S01 设计片段，未写入正式迁移
ALTER TABLE iam_tenant_subscription
    ADD COLUMN roster_version iam_version NOT NULL DEFAULT 1;

CREATE TABLE iam_product_admin (
    tenant_id uuid NOT NULL,
    product_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    account_id uuid NOT NULL,
    admin_version iam_version NOT NULL,
    granted_at timestamptz NOT NULL,
    granted_by uuid NOT NULL REFERENCES iam_account(account_id),
    revoked_at timestamptz,
    revoked_by uuid REFERENCES iam_account(account_id),
    PRIMARY KEY (tenant_id,product_id,membership_id),
    FOREIGN KEY (tenant_id,product_id)
        REFERENCES iam_tenant_subscription(tenant_id,product_id),
    FOREIGN KEY (membership_id,account_id,tenant_id)
        REFERENCES iam_account_tenant(id,account_id,tenant_id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX product_admin_member
    ON iam_product_admin(membership_id,product_id) WHERE revoked_at IS NULL;
```

- 复用订阅的租户产品唯一键。重购更新原行，不删除订阅和管理员。保留名单指 revoked_at 为空的记录，实际生效还要求个人、成员、账号、产品、租户和订阅都有效。名单计数含暂时停用的保留项。每个产品允许零至多位管理员，首次开通不自动插入。
- 每个关系每个产品从未授予时无行，读作 admin_version=1。首次授予插入版本 2。撤销保留行并递增，再次指定同一关系时更新最近授予人和时间、清空撤销字段并递增。仅实际变动的关系更新，名单变更每产品每事务递增一次 roster_version，含离企联撤。版本耗尽禁止绕回，整体回滚并报告冲突。暂时禁用、恢复、过期或续费只影响资格判断，保留这两个名单相关版本。名称调整不改变版本。
- V12 在 iam_audit_log 增 membership_id uuid、subject_account_id uuid、product_id uuid、before_version V、after_version V 五个可空字段，建 (tenant_id,membership_id,created_at DESC,id) 部分索引，条件 membership_id 非空。保留原主键、操作者、服务、请求、动作、目标、结果、时间和白名单摘要，不加业务 FK。加入、禁用、恢复、移除、逐项授予与撤销由 audit 包新增参与当前事务的追加方法，记录实际变化、前后版本及加入邀请或撤销原因。名单变更的前后版本写 admin_version，摘要附名单版本。SecurityAudit.execute 继续独立事务记录请求结果、拒绝和限流，两类动作前缀区分、按 request_id 关联。禁止记录短信码、完整手机号、密码、令牌或邀请链接。
- iam_auth_state_guard、iam_auth_state_outbox 的 state_key 均为 text，无需扩列。成员键形状及解析全部同步。管理员不走 Redis 新键，核验从主库一致快照读取。

## 2. 升级、验证和回退

| 顺序 | 工作及退出条件 |
|---|---|
| 预检 | 以部署库克隆和空库各演练一次。核实 Flyway 至 V11 含 Java V8、租户专用账号、已有约束名、外部依赖视图和索引。统计每租户账号、状态、邀请、订阅、未过期会话、偏好及 guard/Outbox。核实备份可恢复，禁止凭旧计划的无存量假设清库 |
| 切换窗口 | 正式升级前暂停所有会话签发、邀请与管理写入，旧节点排空请求和待补偿，成员旧键 guard 与 Outbox 必须清零，未清先按旧工具核对恢复。禁止直接删除保护键。停止旧写者和旧消费端，核对迁移版本、数据库权限和锁耗时 |
| V12，M1-S01 | 增三列候选键、可空关系列、审计列和所需索引，保留旧 FK 和唯一性。旧租户会话及其 RT 标记撤销，保留已撤销时间与原因，按旧会话退场规则入现有 session Outbox。旧偏好在原唯一性成立时关联唯一的原行作为排序线索，若已移除保留失效引用以触发回退。旧任期无法还原，不能根据邀请时间猜测 |
| V13，M1-S04 | 所有查询、写入和 guard 已能识别关系后，复查偏好映射，新增并验证两处三列 FK，将偏好关系改非空。先删两处旧 FK，再删旧二列 UNIQUE，同一事务建立部分唯一及历史索引。验证旧约束无其他引用再执行，切换邀请为新关系插入 |
| V14，M1-S05 | 确认全部新签发路径已写关系，校验无空关系的活动租户会话，增加并验证上述会话 CHECK。禁止缺失关系的旧授权码、会话或接续凭据通过。归档和补偿均能处理已撤销历史会话 |
| V15，M2-S01 | 加名单版本、授权表及索引。先保证离企联撤与审计，再开放名单写入。部署新版公共与内网 IAM、Portal、管理端，核对 ACL、批量核验容量和补偿积压。仅在双方契约验证后开放业务客户端。M1 子任务是可构建的开发增量，不单独滚动对外发布 |

下列预检查询仅用于后续隔离演练。

```sql
SELECT conrelid::regclass,conname,pg_get_constraintdef(oid)
FROM pg_constraint
WHERE conrelid='iam_account_tenant'::regclass
   OR confrelid='iam_account_tenant'::regclass;
SELECT account_id,tenant_id,count(*) FROM iam_account_tenant
WHERE status <> 'REMOVED' GROUP BY account_id,tenant_id HAVING count(*)>1;
SELECT count(*) FROM iam_recent_tenant r
LEFT JOIN iam_account_tenant m USING(account_id,tenant_id) WHERE m.id IS NULL;
```

异常重复、孤儿、旧迁移缺失、待发布保护或无法证明备份可恢复时停止升级。大表按实测锁时长预留维护窗口。正式切换后复比业务行数和状态，验证旧 sid 拒绝、归档完整、重新登录和新任期隔离。历史 SSO 仅能重新进行有效授权流程，不复活旧业务会话。开放写入前失败可隔离新版并恢复一致备份、重新失效受影响凭证与缓存。已出现多任期或名单写入后只允许向前修复或使用支持新结构的兼容构建，禁止压平历史或直接将旧代码接入。

## WX-02 · 授权时的绑定归属（工单 26 设计增量）

复用 iam_external_identity.id 作为 binding_id。绑定按 WECHAT_MINI、app_id、account_id 和反向 openid 两项唯一约束定位。解绑删除，重建生成新 ID，禁止按账号复用旧值。无需消息、模板或意愿表。

下一空闲 Flyway 版本为 iam_refresh_session 增加可空 UUID 列 wechat_binding_id，仅 WECHAT_MINI 可有值。它是历史快照，不加阻止解绑或导致会话级联删除的外键，不保存 openid。真实微信登录时在原签发事务核对绑定行并记录 ID，首绑时取得新行 ID。刷新沿用，切企沿用来源登录快照，不得重新认领已变更的绑定。Web、历史和非真实微信会话为 NULL，不回填或强退，原登录行为不变。

仅意愿核对分支按已限定的企业、成员、账号、客户端和有效会话匹配 [C07b](../../../integration/docs/iam-store-rbac/02-identity-contract.md) 的会话引用，再比当前绑定 ID。先通过现有关系及会话索引缩小候选，禁止无界扫描会话表。验证执行计划、并发解绑、旧数据升级与回切旧服务。回退可保留可空列，不能由迁移恢复同意或已删绑定。
