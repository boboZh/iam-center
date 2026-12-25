ALTER TABLE iam_account
    ALTER COLUMN password_hash DROP NOT NULL,
    ADD CONSTRAINT account_password_required CHECK (
        password_hash IS NOT NULL OR (account_type='PERSONAL' AND NOT must_change_password)
    );

-- 旧 SSO 及滚动升级期间未标记的写入不能证明已使用密码。
ALTER TABLE iam_sso_session ADD COLUMN authentication_method text NOT NULL DEFAULT 'UNKNOWN'
    CHECK (authentication_method IN ('UNKNOWN','PASSWORD','SMS_CODE','INVITATION'));

CREATE TABLE iam_tenant_invitation (
    invitation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES iam_tenant,
    phone text NOT NULL CHECK (phone ~ '^[0-9]{11}$'),
    member_name text CHECK (member_name ~ '[^[:space:]]'),
    target_product_id uuid REFERENCES iam_product,
    inviter_account_id uuid NOT NULL REFERENCES iam_account,
    token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACCEPTED','REVOKED','EXPIRED')),
    expires_at timestamptz NOT NULL DEFAULT now() + interval '168 hours',
    accepted_account_id uuid REFERENCES iam_account,
    accepted_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at AND updated_at >= created_at),
    CHECK ((status='ACCEPTED') = (accepted_at IS NOT NULL)),
    CHECK ((status='ACCEPTED') = (accepted_account_id IS NOT NULL)),
    CHECK ((status='REVOKED') = (revoked_at IS NOT NULL)),
    CHECK (accepted_at >= created_at AND accepted_at < expires_at),
    CHECK (revoked_at >= created_at AND revoked_at < expires_at),
    CHECK (status <> 'EXPIRED' OR updated_at >= expires_at)
);
-- 读写均按 expires_at 判过期。在同一事务先将到期行改为 EXPIRED 再创建新行。
CREATE UNIQUE INDEX invitation_pending_phone ON iam_tenant_invitation(tenant_id,phone) WHERE status='PENDING';
CREATE INDEX invitation_history ON iam_tenant_invitation(tenant_id,created_at DESC,invitation_id);
