-- V2 support。guard_id 对应 operation_id，非外键，释放后仍允许重试。
CREATE TABLE iam_auth_state_guard (
    state_key text PRIMARY KEY,
    operation_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX guard_age ON iam_auth_state_guard(created_at);
CREATE TABLE iam_auth_state_outbox (
    state_key text PRIMARY KEY,
    guard_id uuid,
    retry_count integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    next_retry_at timestamptz NOT NULL DEFAULT now(),
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX outbox_due ON iam_auth_state_outbox(next_retry_at);
-- 不依赖可能回滚的业务行。仅记录脱敏摘要，独立事务追加。
CREATE TABLE iam_audit_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    request_id text NOT NULL,
    actor_id uuid,
    service_id text,
    tenant_id uuid,
    action text NOT NULL,
    target text NOT NULL,
    result text NOT NULL,
    ip inet,
    device_info text,
    summary text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_time ON iam_audit_log(created_at DESC,id);
CREATE INDEX audit_tenant ON iam_audit_log(tenant_id,created_at DESC);
CREATE INDEX audit_request ON iam_audit_log(request_id);

-- 只校验公钥结构。服务激活前须解码 n、e，校验 RSA 公私钥匹配并试签验签。
CREATE TABLE iam_jwk_key (
    kid text PRIMARY KEY CHECK (kid ~ '[^[:space:]]'),
    status text NOT NULL CHECK (status IN ('ACTIVE','VERIFY_ONLY','RETIRED')),
    public_jwk jsonb NOT NULL,
    CONSTRAINT valid_public_jwk CHECK ((
        jsonb_typeof(public_jwk) = 'object'
        AND jsonb_typeof(public_jwk->'kid') = 'string' AND public_jwk->>'kid' = kid
        AND public_jwk->>'kty' = 'RSA'
        AND jsonb_typeof(public_jwk->'n') = 'string' AND public_jwk->>'n' ~ '^[A-Za-z0-9_-]+$'
        AND jsonb_typeof(public_jwk->'e') = 'string' AND public_jwk->>'e' ~ '^[A-Za-z0-9_-]+$'
        AND NOT (public_jwk ?| ARRAY['d','p','q','dp','dq','qi','oth','k'])
    ) IS TRUE),
    private_key_ciphertext bytea NOT NULL, -- 含 AEAD nonce 与认证标签
    kek_ref text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz NOT NULL,
    verify_until timestamptz,
    retired_at timestamptz,
    CHECK (status='ACTIVE' OR verify_until IS NOT NULL),
    CHECK ((status='RETIRED') = (retired_at IS NOT NULL)),
    CHECK (retired_at >= verify_until)
);
CREATE UNIQUE INDEX one_signing_key ON iam_jwk_key(status) WHERE status='ACTIVE';

CREATE TABLE iam_sso_session (
    session_hash text PRIMARY KEY CHECK (session_hash ~ '^[0-9a-f]{64}$'),
    account_id uuid NOT NULL REFERENCES iam_account,
    account_token_version iam_version NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (created_at <= last_seen_at AND last_seen_at < idle_expires_at AND idle_expires_at <= absolute_expires_at)
);
CREATE INDEX sso_owner ON iam_sso_session(account_id) WHERE revoked_at IS NULL;
CREATE INDEX sso_expiry ON iam_sso_session(idle_expires_at);
