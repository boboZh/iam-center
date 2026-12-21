-- NULL 表示旧操作前态未知。迁移时的业务行不能证明创建 guard 时是否存在。
ALTER TABLE iam_auth_state_guard ADD COLUMN existed_before boolean;
