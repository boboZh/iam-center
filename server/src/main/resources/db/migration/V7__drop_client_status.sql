-- 业务访问由产品及租户订阅控制，保留客户端登记和会话。
ALTER TABLE iam_client_metadata DROP COLUMN status;
