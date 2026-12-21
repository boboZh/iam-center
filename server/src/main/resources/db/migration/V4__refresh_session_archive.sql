-- 只留会话生命周期摘要，不复制令牌哈希、设备信息或 OIDC 凭证。
CREATE TABLE iam_refresh_session_archive (
    session_id uuid PRIMARY KEY,
    account_id uuid NOT NULL,
    tenant_id uuid,
    client_id varchar(100) NOT NULL,
    status text NOT NULL,
    created_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    archived_at timestamptz NOT NULL DEFAULT now()
);
