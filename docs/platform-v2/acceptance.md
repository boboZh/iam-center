# 公共底座 V2 设计验收索引

M0-01 对应评审稿 `3.0.0-draft.3`。下表是开发、联验的追踪入口，尚未切换运行接口。原始设计包是独立输入，使用下方指纹匹配文件。正式增量迁移从 V17 之后开始，样本 SQL 只用于一次性空库。

| 验收 | 需求 | 观察点 | 主要交付卡 |
|---|---|---|---|
| AC01 | R01–02 | 总部、节点约束、店码、经营资料、归属和管辖自动跟随 | M1-01 至 M1-03、M2-02 |
| AC02 | R03–04 | 订阅启停、退役权限、多产品同名内置模板 | M2-01、M2-05 |
| AC03 | R04–05 | 模板复制无持有人，受托分配限角色与范围 | M2-02、M2-05 |
| AC04 | R06–07 | 同一授权覆盖操作和全部目标，核本人及端限制 | M2-02、M2-04、M4-02、M4-04 |
| AC05 | R06–07 | 10 店与万店响应、范围谓词、同版副本、单店增量 | M2-04、M4-01 至 M4-03 |
| AC06 | R06、R08 | 视角往返使旧请求失效，改资料保留登录 | M1-03、M4-02、M4-03 |
| AC07 | R02、R08 | 调店改权主动重登，隔离其他任职 | M2-03、M2-05、M4-02、M4-03 |
| AC08 | R07–08、R14 | 缺键单次权威回源，保护和过期拒绝，防乱序 | M2-03、M4-02 |
| AC09 | R09–10 | H5 申请与审核、定向邀请竞态、重验查结果 | 第二轮 M3-01、M3-02 |
| AC10 | R11 | 一条授权覆盖所有目标，离线资格与发送前复验 | M2-04、M4-02、M4-04 |
| AC11 | R01、R12–13 | 调区保留责任和历史，停用后未结工作可交接 | M1-02、M4-01、M4-04 |
| AC12 | R12–13 | 禁用与离企分开处理，重入不继承旧授权 | M2-03、M4-03、M4-04 |
| AC13 | R13 | 双端、语音、AI、通知、导出统一校验 | M4-03、M4-04 |
| AC14 | R14 | 并发、重放、审计与独立环境复建 | M1-02、M2-03、M4-05 |

M4-05 联验除 AC09 外的全部场景。第一轮沿用手机号定向邀请，另行分配 V2 角色。待巡店切换稳定后才纳入扫码入企的 2 张表和 10 个操作。收费和登录端数（Q16、Q17）不设默认策略。

按 AC01、字段契约和 DDL 解释 M1-01 的置空范围。门店经营阶段创建必填，编辑可省略，不能写 null。地址、预计开业日期、实际开业日期可清空。资料编辑只推进目录与对象版本。

## 输入清单

第一轮 17 张新表，44 个操作（发布 1、IAM 工作区与管理 26、IAM 内网 12、巡店本人 5），51 个 Schema。M0-02 验证空库、拆分服务契约、比对错误映射和消费版本。使用 Python 3.11、PyYAML、jsonschema 和 openapi-spec-validator 在设计目录执行 `python3 -B check-contract.py`。保留相邻两仓目录名以检查跨仓链接。校验通过仅代表设计样本符合检查规则。

以下 SHA-256 相对于设计包中的 IAM 根目录。巡店消费侧见[联验范围](../../../store-copilot/docs/iam-store-rbac/platform-v2-acceptance.md)。

```text
b5f37a7acba1f286bc6a27254576b74b22f72805fdb7fea5f75df16534ba008c  docs/iam-store-rbac/07-platform-v2-decisions.md
b02a793a59e31c5cdc3ff9aa2450605f8e143eb53bad176899dd3203c9228834  docs/platform-v2/01-requirements.md
135a64b9bc0809a8f1895cd332519b0da11afa729bfa08c4e597e7a6f6bb5ec5  docs/platform-v2/02-database.md
bb22254eb3d26e3069ed39f5f3df9c07f6d1dc0ef730ede1700c12b2a4421734  docs/platform-v2/03-contract.md
e7259c64a27b5ad80e6329603fd33f34221648d4082c70713dc17e3036ef5d60  docs/platform-v2/04-delivery.md
a6a4d60dd692287f3f054e57de68917404a84afe2560f1e8d9b88af93dd869d6  docs/platform-v2/check-contract.py
d6a150f51e01b4786976e3f73cd7b6fafd1bb01e3ca3b365a42a8e4a57a46d65  docs/platform-v2/check-schema.sql
a4af7a2e73f7b874ab0abf374f117bdfbf1e2e070a8a85585d5dc66e6100d186  docs/platform-v2/openapi.yaml
532e2325d260a49a96c6c1da5360d351bdf4ee1c9c2bf37445ac3543b97e8398  docs/platform-v2/schema.sql
```
