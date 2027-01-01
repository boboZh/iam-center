# 账号额度与登录限制影响复核

2026-12-29，基于 IAM 与巡店当前代码的评估。[Q16 收费口径、Q17 登录限制](../open-questions.md)均待确认。下文登录互斥改动和用例仅供方案比较。调店、改权必须重新登录，详见[公共底座 V2 决策](07-platform-v2-decisions.md)。

## 登录限制怎么选

| 方案 | 电脑使用巡店，手机登录排班 | 实际影响 |
|---|---|---|
| 账号全局一个登录端 | 电脑下线 | 禁止多设备并用。兼任管理和巡店的员工需要换端登录 |
| Web 与小程序各一个登录端 | 电脑保留 | 适合频繁跨端办公，仍允许两人分端共用账号 |
| 每个产品各一个登录端 | 电脑保留 | 可在不同设备分用不同产品，产品越多可并用的端越多 |

建议以服务端记录的登录实例识别一个登录端。当前 [设备信息](../../server/src/main/java/com/iam/audit/SecurityAudit.java#L99) 只有类别。同一浏览器复用同一 SSO 打开多个产品，允许多个业务 `sid` 归属同一个登录实例。浏览器的不同用户配置、无痕窗口和独立小程序登录按新端处理。不同 AppID 的绑定无法证明是在同一部手机上，严格模式下切换小程序也可能要求重新登录。

登录互斥只能限制同时使用。人数核算需要单独记录获得产品访问资格的成员，按最终选定的计费规则去重。退出、刷新、换端、切店和切角色不改变分配记录。

## 账号额度改动

| 改动位置 | 现状与建议 |
|---|---|
| [订阅服务](../../server/src/main/java/com/iam/product/SubscriptionService.java)、[平台订阅页](../../web/apps/admin/src/Subscriptions.vue) | 当前只维护产品、状态、有效期与版本。额度确定后增加购入、已用、剩余、变更记录和降配检查。业务订阅版本参与令牌校验，单纯扩容建议单独控制版本，避免所有员工重新登录。 |
| [邀请页](../../web/apps/admin/src/Invitations.vue#L31)、[邀请接受](../../server/src/main/java/com/iam/auth/InvitationAcceptance.java#L39)、扫码审核 | 当前邀请默认全选有效产品，接受后有基础访问资格。若开通产品占名额，改为明确选择并展示本次占用。授权落库时锁定相应额度，复核余量并幂等写入。多产品按固定顺序处理，余量不足时提示具体产品，避免静默部分成功。 |
| [成员变更](../../server/src/main/java/com/iam/tenant/MemberService.java#L115)、[产品管理员](../../server/src/main/java/com/iam/tenant/ProductAdminService.java)、统一 RBAC | 预授权、指派管理员、跨产品角色授予和变更、批量导入均可能新增使用人。按本次任职关联资格，重复授权不重复计数。撤权、禁用、恢复、离企及重新入企分别处理。恢复前若已释放名额，重新检查容量。 |
| [租户选择](../../server/src/main/java/com/iam/auth/TenantAuthorizationFlow.java#L213)、[个人产品列表](../../server/src/main/java/com/iam/auth/CurrentIdentityController.java#L97) | 当前企业有订阅、个人在职就可能进入业务登录流程。区分企业已购产品与个人获准产品，邀请直达、切企、签发和刷新一致检查。名额用满时已有资格的人仍能登录。保留管理端查看企业全部已购产品的能力。 |
| [巡店建档](../../../store-copilot/server/src/modules/auth/profile.service.ts#L247)、[候选人](../../../store-copilot/server/src/modules/permissions/eligibility.ts#L198)、[消息投递](../../server/src/main/java/com/iam/tenant/WechatRecipients.java#L39) | 巡店当前区分 BASIC、AUTHORIZED、NONE。盘点邀请回执、管理员和本地授权后去重，避免漏掉未登录的已授权成员。回收产品资格后停止新派单和依赖该资格的通知，保留历史与交接。换端下线不影响仍有资格的离线收件人。 |

可用测试数据分别统计各产品获准人数和跨产品去重人数，对比两种口径。现有联调数据无需迁移。收费口径确认前不自动扣减或清退成员。

## 若采用登录互斥，涉及的改动

1. **登录来源**　[PortalSession](../../server/src/main/java/com/iam/auth/PortalSession.java#L60)、[授权码兑换](../../server/src/main/java/com/iam/auth/SasCodeProvider.java#L87)、[微信登录及首绑](../../server/src/main/java/com/iam/auth/WechatLoginService.java#L84)、[邀请接续](../../server/src/main/java/com/iam/auth/InvitationHandoff.java#L96) 统一区分主动登录和已有登录态复用。扫码申请、预览、失败登录和被替换的旧端静默授权不得接管账号。
2. **会话建立与替换**　[RefreshTokenStore](../../server/src/main/java/com/iam/token/RefreshTokenStore.java#L131) 目前每次签发创建独立会话。建议在账号级串行完成登录实例切换、旧实例的 SSO 与刷新令牌撤销、业务会话失效和补偿记录写入。失败回滚，不提前踢人。保留同一登录实例内其他产品会话。旧端迟到的刷新、退出或授权码兑换不能影响新端。
3. **切企和验权**　[切企](../../server/src/main/java/com/iam/token/RefreshTokenStore.java#L160) 当前产生新 sid，原 sid 可独立刷新。切企应沿用同一登录实例，沿用巡店关闭原上下文的顺序。签发、刷新、[会话核验](../../server/src/main/java/com/iam/token/SessionAuthority.java#L44)、Redis 命中与 mTLS 回源均须拒绝已被替换的实例。复用账号保护及 Outbox，防止旧缓存迟到回填。仅异步批量撤销无法保证即时生效。
4. **业务端反馈**　[巡店认证](../../../store-copilot/server/src/modules/auth/iam.service.ts#L245) 已检查五项状态并严格解析字段。若扩展撤销原因，同步更新契约、缓存和两端解析。Web BFF、小程序、语音长连接、离线补传要停止旧端操作，保留原身份草稿，提示重新登录，不能自动抢回登录态。

## 需要覆盖的回归

- 最后一个名额并发分配、重复扫码审核、多角色多店去重、已有资格者在满额时登录、撤权再授、降配与续订。
- 待 Q17 明确后，在选定的互斥范围内验证并发登录、失败登录保留原端、同一 SSO 跨产品复用，以及替换后旧 SSO、授权码、访问令牌和刷新令牌不能恢复访问。范围外的端应不受影响。
- 保留 [切企用例](../../server/src/test/java/com/iam/auth/SwitchTenantIT.java#L59) 中同一登录实例的切换语义，补充跨实例撤销。保留 [巡店角色会话并发测试](../../../store-copilot/server/test/rbac-db-session.spec.ts#L42) 的版本冲突校验，另从真实认证入口验证旧端被拒。
- Redis 发布延迟、回源失败、迟到响应、Web 多标签、语音断开与离线草稿恢复。V2 联调使用新会话。
