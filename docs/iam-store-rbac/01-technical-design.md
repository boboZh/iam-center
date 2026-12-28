# IAM 技术设计

本设计面向 Java 21 单模块 Spring Boot、SAS、PostgreSQL、Redis 和 Vue 双入口。类名相对 [com/iam](../../server/src/main/java/com/iam)，页面相对 [web/apps](../../web/apps)。需求编号见[来源说明](README.md)。

## 1. 当前工作树核查与目标边界

| 需求 | 当前实现和缺口 | 调整与验证入口 |
|---|---|---|
| IAM-01、02 | tenant/TenantService.create 原子写租户、专用账号及关系。admin/src/Tenants.vue 只保留初始凭证，列表行另有产品订阅按钮。product/SubscriptionService.put 通过 expected_version 与保护键更新状态和起止时间 | 复用原事务与版本，建租成功接引导。M2-S05，I10 |
| IAM-03、04、05、16 | App.vue 仅有平台产品目录、租户成员入口。AdminSecurity 除成员、邀请、审计外默认平台范围。IAM 角色表无个人产品管理员语义 | 新增独立租户入口、租户级路由匹配、名单、有效身份和撤销。M2-S01 至 M2-S04，I07 至 I09 |
| IAM-06、09 | V10 存本次 join_invitation_id，工作树 V11 已改多产品。InvitationPolicy 检查未移除关系和所选订阅，InvitationFlow.lookup 对重复接受返回冲突，InvitationAcceptance.restore 原地恢复旧关系 | 保留多选及效果幂等，删除 restore，首次及再入企统一插入。M1-S04、M2-S05，I04、I10 |
| IAM-07、08、17 | V1 有 UUID 主键，另有账号企业唯一及两处引用。MemberController 按账号分页和写入，MemberService.member 未过滤历史。InvitationHandoff.checkIdentity 左联查首行 | 替换唯一约束与外键，展示、写入、审计按关系，预览只查未移除行。M1-S01、M1-S04、M1-S05，I01、I05 |
| IAM-10、11 | MemberService.change 状态变化递增版本，移除清空加入依据、关闭待接受邀请。按账号企业写 guard，未逐条撤销关联产品管理员、会话及 RT | 状态键细化、会话家族精确撤销，保留加入来源与历史。M1-S05、M2-S01，I05、I07 |
| IAM-12、13 | TenantAuthorizationFlow、RefreshTokenStore 与 SessionAuthority 靠账号企业关联，声明只含成员版本。AuthStateKey、AuthStateLookup 和会话快照缺关系 ID | 改业务签发、授权码、刷新、切企、偏好、管理端内部 SQL 和全部缓存链。M1-S02 至 M1-S04，I02、I03 |
| IAM-14、15 | InternalMemberController 的 active-batch 仅返回有效账号和姓名。历史 batch 按账号，无法区分任期。既有邀请依据按账号取 | 分离关系目录、精确核验和本次邀请依据。M2-S03，I08 |
| IAM-18 | docs/tests、Java IT 和浏览器测试已有多产品、重放、guard、过期回归。InvitationIT 仍断言原 UUID 恢复及版本 3 | 两次契约收口，替换已失效断言，保留拒绝路径并加同版本异关系。M1-S06、M2-S06，I06、I11 |

## 2. 一次入企，一条关系

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: 首次确认邀请并新建关系
    ACTIVE --> DISABLED: 临时禁用
    DISABLED --> ACTIVE: 恢复后重新登录
    ACTIVE --> REMOVED: 正式移除
    DISABLED --> REMOVED: 正式移除
    REMOVED --> [*]: 永久保留历史
```

重新接受新邀请产生另一条状态链。关系版本从 1 开始，仅状态变化递增。称呼改变不动版本。全局账号停用、成员禁用和企业停用互相独立。账号与成员均启用、租户启用、产品启用、订阅有效时才具备 IAM 业务身份，能否使用具体业务还由 Store 本地产生的授权与停用状态决定。

**加入。** 保留租户管理员手动分享、默认七天、一手机号一租户最多一条 PENDING、重新生成使旧链接失效、仅预览或发码不入企。邀请多选在创建和重发时整批校验，零项合法。沿用 InvitationFlow 对当前会话、明确确认、号码、验证码用途及邀请的约束。个人账号复用原密码与微信绑定，禁止借邀请启用禁用账号或关系。确认事务按现有手机号互斥和账号锁、租户锁、邀请锁依次复核，锁后使用 Clock 检查截止、租户保护、产品 ID 有序集合和身份。插入 MEMBER 行并取得新 ID，标记 ACCEPTED 和记录加入审计同事务提交。唯一冲突或重复提交仅一次成功，重复已接受返回 409，不补发 SSO 或直达凭据。并发冲突若先被一次性验码拦截，按原验证码错误返回，不重复写入。未到提交前的失败回滚全部写入。

**接续。** InvitationHandoff.finish 在提交后逐个产品尝试签发五分钟一次性上下文，绑定 SSO、账号、客户端、受邀企业、产品、邀请及关系。签发、消费、授权码保存与兑换均复核本关系与 join_invitation_id。入口异常、SSO 建立失败、停订或用户未点击保留入企结果，不能回退其他企业或推断管理员。接受时已取得所选产品的基础资格依据，Store 按关系和邀请幂等落实。没有目标仅加入企业。已在职个人可由租户管理员直接指定为产品管理员，无需补邀。

**离企。** 普通交接不影响 IAM。正常顺序为租户管理员安排管理接替并撤销，产品分别办结，最后 IAM 移除。紧急情况允许 IAM 先移除。移除事务保留原关系、账号、其他企业、SSO 及历史邀请，终止该关系下所有产品管理授权，包含停订产品。关闭同企业同号码残留待接受邀请。Store 在操作时识别明确的 REMOVED 并按旧关系处理遗留工作。没有分布式事务，核验后刚提交的工作仍须按旧关系查找。禁用保留管理授权与任务，恢复需新会话。

## 3. 登录、切企和授权状态

```mermaid
sequenceDiagram
    participant C as 产品 BFF 或小程序
    participant A as IAM 授权入口
    participant P as PostgreSQL
    participant R as Redis
    C->>A: 授权码兑换或微信登录绑定
    A->>P: 选关系并在状态锁内复核身份、订阅、版本
    A->>P: 同事务建立 sid、RT、偏好、Outbox
    A->>R: 提交后发布会话
    A-->>C: 双令牌与关系 ID、版本
    C->>R: 服务端只读五键
    opt 缺失或损坏且没有保护态
        C->>A: mTLS 回源，含关系 ID
        A->>P: 重验 sid 归属并取一致快照
        A-->>C: 五项完整状态或明确错误
    end
    C->>A: mTLS 实时核验本次涉及的关系
    A-->>C: 关系、账号、管理身份和版本
```

- **业务 Web。** Portal 默认短信或密码登录。精确回调、state、nonce、S256 PKCE、Basic 换码及 ID Token 验证不变。TenantAuthorizationFlow.Selection 内部保留关系 ID 和版本。SasAuthorizationStore.saveCode 锁后复选并比较，attributes 追加两字段。SasCodeProvider 兑换时核对同一关系及版本，旧码即使同租户的新关系有效也拒绝。管理登录仍仅允许相应专用账号、密码及既有改密约束，外部令牌形状不变。
- **小程序。** WechatLoginService、WechatBindingService 继续按登记产品及 AppID 识别，未绑定走一次性 binding_ticket 与 phone_code。签发事务同写绑定、会话与偏好，失败不留下部分状态。登录、JWT 和目录不含 openid。仅授权的后台证书可通过 [C07b](../../../integration/docs/iam-store-rbac/02-identity-contract.md) 在发送时解析。WX-02 另存[会话绑定快照](02-database-design.md)，不扩展登录响应。
- **选择。** 在已登记且启用的产品下，零个可用企业拒绝，一个自动进入，多个优先同产品上次使用且关系仍匹配的企业，否则按 joined_at、tenant_id 升序首项。旧偏好失效标 tenant_fallback。定向访问仅本次覆盖。RefreshTokenStore.rememberTenant 只在成功签发新业务登录或切换时写，刷新不改。主动切换从目标企业实时解析唯一有效关系，锁内重新比较来源与目标。绝对截止不延长，新旧 sid 在 IAM 可独立刷新退出。切换失败不改原会话与偏好。Store 另行重建该端上下文。
- **签发和轮换。** RefreshTokenStore.NewSession、Owner、issueLocked 传并比对预选关系。SessionAuthority.load/require 以 sid 和三列关系联接同时查有效期、账号、企业、订阅及 guard。AccessTokenCustomizer、AccessTokenVerifier、BusinessTokens、SasCodeProvider 和 RefreshTokenRotationAuthenticationProvider 同步业务字段。刷新不重新选择成员，维持单一当前 RT、历史哈希、重放撤销整个 sid、空闲七天和绝对三十天约束。停订仍检测归属匹配的已消费 RT 重放。退出当前 sid 撤销该家族，全局退出按账号撤销全部设备与 SSO。产品管理员身份不写入令牌。
- **管理端的隐式依赖。** AdminAccess、admin/bff/BffSessions 从已校验的 sid 取得租户专用管理员关系，再检查管理态、会话、成员版本及新 guard 键。平台管理无关系。AccountAccessService、MemberService.requireAnotherAdmin、TenantAuthorizationFlow.requireAvailable、SasAuthorizationStore.keys 的 SQL 拼接与 Java 键构造同步修改。个人账号上旧 iam_role 不得获得管理资格。

### 缓存与失效

依[身份契约](../../../integration/docs/iam-store-rbac/02-identity-contract.md)使用五键。AuthStateKey 正则、split_part 第五段、AuthStateService.change 的 existed_before、guard 恢复和快照读都要核对关系 ID。AuthStateLookup.Context 的归属预检和 REPEATABLE READ 内复检同时比 sid、账号、企业、产品、关系。AuthStateCache 的 RECOVER 和 SAFE_SET_SESSION 除 sameFields 还需比较关系值，不允许旧值覆盖撤销、阻断或更新版本。成员普通键七天，保护键无 TTL。会话有效值到绝对截止后一小时，撤销值至多一小时且不超过绝对截止。回源标记沿用三十秒。旧格式键不读、不作为降级依据。

成员变更按 AuthStateTransactions 字典序事务锁、首次只读校验、guard 入库、锁外 BLOCKED、二次锁内校验、写状态及 Outbox、提交后发布的顺序。复检因并发失效时走已有可补偿的 RESOURCE_CONFLICT 路径，不能让 NOT_FOUND 等未覆盖异常无意遗留保护。涉及会话时在变更事务内按 sid 升序锁定属于该关系的会话，再撤销其 RT 和登记对应 session Outbox，避免与全局退出和归档逆序。提交后尝试发布，失败由 OutboxOperations 重试。guard 不跨任期复用，release 按 operationId 核对。Redis 在保护前失败阻止业务变更，已提交后发布失败不能重新执行业务。正式移除及禁用后实时核验也将拒绝旧会话。

## 4. 管理名单与界面

1. 平台端 Tenants.vue 继续预查不可变编码和派生用户名，事务冲突提示换码。用创建结果的 tenant 记录引导，先保留 Credentials.vue 的一次性复制机会，关闭后默认进入对应 Subscriptions.vue，可跳过。订阅失败不撤销建租。订阅以 ACTIVE、DISABLED 和左闭右开有效期判定。全局产品停用保留各租户订阅状态，恢复不重开已停用订阅。续费或重购更新同一订阅行和版本，旧凭证不恢复。
2. App.vue 租户入口新增「产品管理」，仅显示当前有效产品，列表右侧按保留名单人数显示「指定产品管理员」或「管理产品管理员」。空态不显示购买、历史或业务权限入口。可搜索有效个人，已在名单但临时停用的人显示暂停，允许保留或撤销。多人增补、替换、全部撤销使用同一接口。刷新、回到页面、期限到达及提交前重新加载。订阅失效关弹窗并移除该产品，网络失败展示重试，不把读取失败当作空名单。冲突重新展示差异后人工重新提交。
3. Members.vue 以关系为行标识，历史只读。Invitations.vue 保留新建默认全选有效产品，手工清空后刷新不重新选。Portal Invite.vue 保留身份匹配提示、逐项主动点击和不可用原因。邀请不加管理员选项。
4. Members.vue 复用现有确认框，仅为「移除」展示 [IAM-10 专用提示](../../../store-copilot/docs/product-admin-changes.md#iam-10-移除员工二次确认)。标题示例为 **确认移除员工「张三」？** 保留当前企业与员工信息，默认聚焦「取消」，红色「确认移除」才提交所选关系及预期版本。取消或关闭不发请求。正常和紧急移除均不查询交接进度，不改变禁用、恢复流程或移除接口。

   > 移除后不可恢复，将立即下线其在本企业的所有会话并撤销产品管理员身份，建议业务交接完成后操作；如需暂停访问可先使用「禁用」

**写并发。** 新服务放 tenant 包，避免 tenant 与 admin 相互依赖。先预读目标账号集合，按 UUID 排序锁操作者和涉及账号，再锁租户、产品、对应订阅、关系和授权行。同一租户的成员变更与名单更改共用租户行互斥，离企按 product_id 排序锁定相关订阅后处理关系与授权。锁后复核操作者专用账号、当前会话、租户、目标归属、guard、订阅窗口和名单版本，集合变化返回冲突。只对新增关系要求有效个人，禁止借新增绕过暂停。全量差分写授权、版本和逐关系成功审计同事务，任一失败回滚。授权本身不更改订阅、成员版本及全局账号版本。实时读取主库，提交后的新核验立即可见。并发中的旧结果由 Store 核对版本，不能承诺回收已经返回的响应。

## 5. 关键交错与实施约束

| 并发路径 | 序列化依据和后果 |
|---|---|
| 同一邀请并发、再次入企与移除 | 按手机号复用账号、租户与邀请加锁，事务内检查未移除关系，部分唯一索引兜底。若旧关系已被禁用，不得再创建。历史邀请依据不清空，旧邀请的接受状态禁止再次消费 |
| 刷新、切换与成员失效 | 预读只确定锁键。RefreshTokenStore 的 rotate 与 switchTenant 和变更共用对应关系键。获得锁后若发现预读关系或状态已变，整体拒绝，不在原事务中追加新关系键。先签发后移除则该 sid 必被本次撤销覆盖，先移除则后签发失败 |
| 指定管理员与正式移除 | 双方复核同一租户行。先指定时移除事务会撤销新增授权，先移除时新增无有效目标。临时禁用仅暂停，在名单中保留且允许撤销。门店工作不在该锁内 |
| 变更订阅、停用产品与写名单 | 沿用 SubscriptionService 和 ProductService 对产品、订阅的锁序。锁后重新取 Clock 复核时间窗、保护和订阅。写前再验，停订在先拒绝名单变更，合法变更在先则原样保留并隐藏入口。离企联撤不要求有效订阅 |
| 管理员撤销与再次指定 | 管理权只从有效名单读。新授予使 admin_version 严格大于撤销前数值。重新映射管理角色前须刷新 Store 上下文，避免旧页面沿用旧管理授权 |
| 待发布与归档 | 会话状态撤销先于补偿入库，归档跳过 Outbox 并在行锁后复查。归档后旧 sid 回源无记录，禁止回退到当前员工身份 |

**包边界。** ArchitectureTest 禁止依赖环和领域包反向依赖 admin，统一注入 Clock。管理端令牌和路由检查留在 admin，由其传递已验证的操作者 ID、租户、sid 及版本给 tenant 包。tenant 只依赖本域、基础设施和已有下层服务，新增关系撤销 SQL 可复用 token 包事务内方法。现有 SecurityAudit.execute 是提交后记录请求结果，不能直接充当同事务变化明细。AuditController.safeSummary 过滤非白名单摘要，变更审计 target 使用关系 ID，以 request_id 与结构化列查询完整细节，不开放自由文本回显。
