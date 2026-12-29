# V2 隔离联调契约

本目录锁定[设计包](../acceptance.md)的 3.0.0-draft.3。保持 V1 现行接口不变。以下子集尚未部署，保留原始操作、参数、响应和可达组件，按调用身份分别使用。

| 文件 | 边界 |
|---|---|
| [publisher.json](publisher.json) | 发布证书，1 个目录发布操作 |
| [workspace.json](workspace.json) | 管理工作区 Cookie，26 个操作，受托个人无角色定义权 |
| [internal.json](internal.json) | 内网服务证书，12 个操作，按产品与操作白名单分别限制运行和同步身份 |
| [errors.json](errors.json) | 14 个 V2 错误码到 HTTP 状态的映射，不用于 OAuth 端点 |

按原设计包运行 `python3 -B check-contract.py`。从 IAM 根目录运行 `python3 -B docs/platform-v2/split_contract.py /path/to/openapi.yaml /path/to/new-directory`，需要 PyYAML 和 openapi-spec-validator。只接受索引记录的原件。比较输出 iam 目录和这里的 JSON，store 目录与相邻巡店 docs/contracts/platform-v2 下的 JSON。两仓各自的 lock.json 绑定原件与子集的 SHA-256，升级需同步复核测试锁及两侧差异。

在两仓分别运行 `python3 -B -m unittest discover -s docs/tests` 和 `python3 -B -m unittest discover -s docs/contracts`。巡店独立运行检查消费锁，两仓相邻时也比较共享内容。
