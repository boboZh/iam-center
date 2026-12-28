# Store 登记与容量检查

从 IAM 根目录运行 `python3 deploy/clients/store-copilot/check.py deploy/clients/store-copilot/registration.example.json`。实际核对使用仓库外的脱敏登记摘录，按[接入手册](../../../docs/store-copilot-integration.md)替换产品、双端登记、入口、服务指纹、来源、额度和 Redis 读账号。禁止复制真实密钥、令牌或连接串。

- `public.yml.example` 合入公共实例。`internal.yml.example` 合入内网实例。分别设置 `STORE_API_VERIFY_PER_MINUTE`、`STORE_WORKER_VERIFY_PER_MINUTE`，将解析后的正整数写入摘录。37、41 仅为合成测试值。轮换期同一服务的两张证书共用额度，多个租户及实例共享该服务的核验计数。
- 分服务统计最忙 60 秒内每次核验去重分批后的请求数，每批最多 200 个关系，计入重试和后台任务。独立测目录、回源、核验与撤权，按实测分配额度。未配置时核验拒绝读取，超限返回 429 和 Retry-After。
- `identity.example.json` 提供业务与管理响应、五键回源、名单、核验及邀请依据的离线夹具。运行 `python3 -B -m unittest discover -s docs/tests` 检查。上线前仍需实测证书、来源、双产品隔离、只读 ACL、失败恢复和双方契约。

## WX-02 双服务登记

此单产品示例按一个指定发送小程序核对。分别填写 STORE_API_CERT_SHA256、STORE_WORKER_CERT_SHA256，配套 STORE_API_SOURCE_CIDR、STORE_WORKER_SOURCE_CIDR 取直连来源。每个环境单独核实 AppID 和 IAM_MINI_CLIENT_ID。两个进程分别挂载证书与私钥，轮换时追加同服务、同产品的新指纹，复验后删除旧指纹。禁止共用证书或将后台私钥挂载到 API。

只在拟开通 C07 的内网实例上合并 wechat 块。按操作指定允许的 clients，登记摘录核对单客户端、双操作已开通场景。STORE_WECHAT_TOKEN_PER_MINUTE 与 STORE_WECHAT_RECIPIENT_PER_MINUTE 独立配置，超时样例接受正整数 ms 或 s。示例 60、450 和并发 2 均为合成值。逐条解析按 5 次/秒已达 300 次/分钟，另计意愿、跳过、重试与突发。按[实际环境](../../../docs/store-copilot-integration.md#工单-26-微信后台服务)复测线程、请求延迟与连接池后再分配。凭据权限覆盖整个 Worker 进程，撤权无法召回已签发的微信凭据。
