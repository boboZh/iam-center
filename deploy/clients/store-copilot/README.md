# Store 登记与容量检查

从 IAM 根目录运行 `python3 deploy/clients/store-copilot/check.py deploy/clients/store-copilot/registration.example.json`。实际核对使用仓库外的脱敏登记摘录，按[接入手册](../../../docs/store-copilot-integration.md)替换产品、双端登记、入口、服务指纹、来源、额度和 Redis 读账号。禁止复制真实密钥、令牌或连接串。

- `public.yml.example` 合入公共实例。`internal.yml.example` 合入内网实例。按服务 ID 设置 `STORE_VERIFY_PER_MINUTE`，将解析后的正整数写入摘录。37 仅为合成测试值。轮换期同一服务的两张证书共用额度，多个租户及实例共享该服务的核验计数。
- 分服务统计最忙 60 秒内每次核验去重分批后的请求数，每批最多 200 个关系，计入重试和后台任务。独立测目录、回源、核验与撤权，按实测分配额度。未配置时核验拒绝读取，超限返回 429 和 Retry-After。
- `identity.example.json` 提供业务与管理响应、五键回源、名单、核验及邀请依据的离线夹具。运行 `python3 -B -m unittest discover -s docs/tests` 检查。上线前仍需实测证书、来源、双产品隔离、只读 ACL、失败恢复和双方契约。
