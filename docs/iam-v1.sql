-- IAM V1 / PostgreSQL 16。V16 空 schema 结构基线。部署通过 Flyway 升级，禁止在存量库直接执行本文件。
-- 服务按统一 Clock 写入 UTC 时间，期限精确到整秒。版本不得回退，限制在 JS 安全整数内。
-- V1 core
CREATE DOMAIN iam_version AS bigint CHECK (VALUE BETWEEN 1 AND 9007199254740991);
CREATE DOMAIN iam_status AS text CHECK (VALUE IN ('ACTIVE','DISABLED'));

CREATE TABLE iam_account (
    account_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username varchar(64) UNIQUE CHECK (username = lower(btrim(username)) AND username <> '' AND username !~ '^[0-9]{11}$'),
    phone text UNIQUE CHECK (phone ~ '^[0-9]{11}$'),
    password_hash text CHECK (password_hash <> ''),
    display_name text NOT NULL CHECK (display_name ~ '[^[:space:]]'),
    account_type text NOT NULL CHECK (account_type IN ('PERSONAL','PLATFORM','TENANT_ADMIN')),
    platform_role text CHECK (platform_role IN ('PLATFORM_SUPER_ADMIN','PLATFORM_ADMIN','PLATFORM_AUDITOR')),
    must_change_password boolean NOT NULL DEFAULT false,
    status iam_status NOT NULL DEFAULT 'ACTIVE',
    account_token_version iam_version NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT account_password_required CHECK (password_hash IS NOT NULL OR (account_type='PERSONAL' AND NOT must_change_password)),
    CHECK (username IS NOT NULL OR phone IS NOT NULL),
    CHECK (CASE WHEN account_type='PERSONAL' THEN phone IS NOT NULL
                ELSE username IS NOT NULL AND phone IS NULL END),
    CHECK (account_type <> 'TENANT_ADMIN' OR platform_role IS NULL)
);

CREATE TABLE iam_tenant (
    tenant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_code varchar(20) UNIQUE NOT NULL CHECK (
        tenant_code COLLATE "C" ~ '^[a-z][a-z0-9]{1,19}$'
        AND tenant_code NOT IN ('admin', 'system', 'platform', 'iam', 'root')
    ),
    tenant_name varchar(100) NOT NULL CHECK (tenant_name ~ '[^[:space:]]'),
    status iam_status NOT NULL DEFAULT 'ACTIVE',
    tenant_version iam_version NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION iam_keep_tenant_code() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_code IS DISTINCT FROM OLD.tenant_code THEN
        RAISE EXCEPTION 'tenant_code is immutable' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER keep_tenant_code BEFORE UPDATE ON iam_tenant
    FOR EACH ROW EXECUTE FUNCTION iam_keep_tenant_code();

-- 服务端在建租事务中为每个租户创建唯一的 TENANT_ADMIN 专用账号及管理员关系，禁止跨租、停用或移除该管理员。
-- 服务锁定账号和租户，禁止 PLATFORM 入租。PERSONAL 不得提升为管理员，加入只写 MEMBER，重加新建版本为 1 的关系。
CREATE TABLE iam_account_tenant (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES iam_account,
    tenant_id uuid NOT NULL REFERENCES iam_tenant,
    member_name text,
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED','REMOVED')),
    iam_role text NOT NULL DEFAULT 'MEMBER' CHECK (iam_role IN ('MEMBER','TENANT_ADMIN')),
    membership_version iam_version NOT NULL DEFAULT 1,
    joined_at timestamptz NOT NULL DEFAULT now(),
    removed_at timestamptz,
    UNIQUE (account_id,tenant_id),
    CHECK ((status='REMOVED') = (removed_at IS NOT NULL))
);
CREATE INDEX membership_search ON iam_account_tenant(tenant_id,status,account_id);
CREATE INDEX membership_order ON iam_account_tenant(account_id,joined_at,tenant_id) WHERE status='ACTIVE';

CREATE TABLE iam_product (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    product_code text UNIQUE NOT NULL CHECK (product_code ~ '^[A-Z][A-Z0-9_]{0,31}$' AND product_code <> 'IAM_ADMIN'),
    product_name text NOT NULL CHECK (product_name ~ '[^[:space:]]'),
    status iam_status NOT NULL DEFAULT 'ACTIVE'
);
CREATE TABLE iam_tenant_subscription (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES iam_tenant,
    product_id uuid NOT NULL REFERENCES iam_product,
    status iam_status NOT NULL DEFAULT 'ACTIVE',
    entitlement_version iam_version NOT NULL DEFAULT 1,
    starts_at timestamptz NOT NULL,
    expires_at timestamptz,
    -- 接口传 UTC Unix 秒，范围为 1970 至 9999 年。永久订阅不设截止。
    CHECK (starts_at BETWEEN timestamptz '1970-01-01 00:00:00+00' AND timestamptz '9999-12-31 23:59:59+00'),
    CHECK (expires_at IS NULL OR expires_at <= timestamptz '9999-12-31 23:59:59+00'),
    CHECK (expires_at > starts_at),
    UNIQUE (tenant_id,product_id)
);
CREATE INDEX subscription_product ON iam_tenant_subscription(product_id,tenant_id);

-- 仅成功登录/切换时 UPSERT，软删除后保留以便识别失效回退。
CREATE TABLE iam_recent_tenant (
    account_id uuid NOT NULL,
    product_id uuid NOT NULL REFERENCES iam_product,
    tenant_id uuid NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id,product_id),
    FOREIGN KEY (account_id,tenant_id) REFERENCES iam_account_tenant(account_id,tenant_id)
);
CREATE TABLE iam_external_identity (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES iam_account,
    provider text NOT NULL CHECK (provider='WECHAT_MINI'),
    app_id text NOT NULL CHECK (app_id <> ''),
    openid text NOT NULL CHECK (openid <> ''),
    unionid text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider,app_id,openid),
    UNIQUE (provider,app_id,account_id)
);
CREATE INDEX identity_account ON iam_external_identity(account_id);

-- Spring Authorization Server 1.4.8 JDBC schema (Apache-2.0)，按随包说明适配 PG。
-- client_secret 只写密码编码器输出。attributes 承载 PKCE、nonce、sid 及适用租户。
CREATE TABLE oauth2_authorization_consent (
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorities varchar(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
);
CREATE TABLE oauth2_registered_client (
    id varchar(100) NOT NULL,
    client_id varchar(100) NOT NULL,
    client_id_issued_at timestamptz DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret varchar(200) DEFAULT NULL,
    client_secret_expires_at timestamptz DEFAULT NULL,
    client_name varchar(200) NOT NULL,
    client_authentication_methods varchar(1000) NOT NULL,
    authorization_grant_types varchar(1000) NOT NULL,
    redirect_uris varchar(1000) DEFAULT NULL,
    post_logout_redirect_uris varchar(1000) DEFAULT NULL,
    scopes varchar(1000) NOT NULL,
    client_settings varchar(2000) NOT NULL,
    token_settings varchar(2000) NOT NULL,
    PRIMARY KEY (id)
);
CREATE TABLE oauth2_authorization (
    id varchar(100) NOT NULL,
    registered_client_id varchar(100) NOT NULL,
    principal_name varchar(200) NOT NULL,
    authorization_grant_type varchar(100) NOT NULL,
    authorized_scopes varchar(1000) DEFAULT NULL,
    attributes text DEFAULT NULL,
    state varchar(500) DEFAULT NULL,
    authorization_code_value text DEFAULT NULL,
    authorization_code_issued_at timestamptz DEFAULT NULL,
    authorization_code_expires_at timestamptz DEFAULT NULL,
    authorization_code_metadata text DEFAULT NULL,
    access_token_value text DEFAULT NULL,
    access_token_issued_at timestamptz DEFAULT NULL,
    access_token_expires_at timestamptz DEFAULT NULL,
    access_token_metadata text DEFAULT NULL,
    access_token_type varchar(100) DEFAULT NULL,
    access_token_scopes varchar(1000) DEFAULT NULL,
    oidc_id_token_value text DEFAULT NULL,
    oidc_id_token_issued_at timestamptz DEFAULT NULL,
    oidc_id_token_expires_at timestamptz DEFAULT NULL,
    oidc_id_token_metadata text DEFAULT NULL,
    refresh_token_value text DEFAULT NULL,
    refresh_token_issued_at timestamptz DEFAULT NULL,
    refresh_token_expires_at timestamptz DEFAULT NULL,
    refresh_token_metadata text DEFAULT NULL,
    user_code_value text DEFAULT NULL,
    user_code_issued_at timestamptz DEFAULT NULL,
    user_code_expires_at timestamptz DEFAULT NULL,
    user_code_metadata text DEFAULT NULL,
    device_code_value text DEFAULT NULL,
    device_code_issued_at timestamptz DEFAULT NULL,
    device_code_expires_at timestamptz DEFAULT NULL,
    device_code_metadata text DEFAULT NULL,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX sas_client_identifier ON oauth2_registered_client(client_id);

ALTER TABLE iam_product
    ADD COLUMN default_web_client_id varchar(100) REFERENCES oauth2_registered_client(client_id),
    ADD COLUMN entry_url text,
    ADD CONSTRAINT product_web_entry_pair CHECK ((default_web_client_id IS NULL) = (entry_url IS NULL));

CREATE INDEX sas_code ON oauth2_authorization(authorization_code_value);
CREATE INDEX sas_state ON oauth2_authorization(state);
-- 自定义授权存储剥离原始 RT，含 attributes/metadata，续签只查 iam_refresh_token。
ALTER TABLE oauth2_authorization ADD CONSTRAINT no_plain_rt CHECK (refresh_token_value IS NULL);

CREATE TABLE iam_client_metadata (
    registered_client_id varchar(100) PRIMARY KEY REFERENCES oauth2_registered_client(id),
    product_id uuid REFERENCES iam_product,
    client_type text NOT NULL CHECK (client_type IN ('WEB','WECHAT_MINI')),
    wechat_app_id text,
    wechat_app_secret_ciphertext text,
    wechat_app_secret_key_version integer,
    CHECK (CASE WHEN client_type='WEB' THEN wechat_app_id IS NULL AND wechat_app_secret_ciphertext IS NULL
                AND wechat_app_secret_key_version IS NULL
           ELSE product_id IS NOT NULL AND (wechat_app_id ~ '[^[:space:]]') IS TRUE
                AND (length(wechat_app_secret_ciphertext) >= 40 AND wechat_app_secret_key_version > 0) IS TRUE END)
);
-- 仅 iam-admin-web 允许 product_id 为空，注册服务校验。业务端按产品和租户订阅控制可用性。client_id 为 OAuth 公开标识。
CREATE INDEX client_product ON iam_client_metadata(product_id);
CREATE TABLE iam_refresh_session (
    session_id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES iam_account,
    tenant_id uuid REFERENCES iam_tenant,
    client_id varchar(100) NOT NULL REFERENCES oauth2_registered_client(client_id),
    client_type text NOT NULL CHECK (client_type IN ('WEB','WECHAT_MINI')),
    audience text NOT NULL CHECK (audience ~ '^[A-Z][A-Z0-9_]{0,31}$'),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED')),
    account_token_version iam_version NOT NULL,
    tenant_version iam_version,
    membership_version iam_version,
    entitlement_version iam_version,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_refresh_at timestamptz,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text,
    device_info text,
    oidc_session_id text,
    oidc_auth_time timestamptz,
    authorized_scopes text,
    FOREIGN KEY (account_id,tenant_id) REFERENCES iam_account_tenant(account_id,tenant_id),
    CHECK (created_at < idle_expires_at AND idle_expires_at <= absolute_expires_at),
    CHECK ((status='REVOKED') = (revoked_at IS NOT NULL)),
    CHECK ((tenant_id IS NULL) = (tenant_version IS NULL)),
    CHECK ((tenant_id IS NULL) = (membership_version IS NULL)),
    CHECK ((audience='IAM_ADMIN') = (entitlement_version IS NULL)),
    CHECK (CASE WHEN audience='IAM_ADMIN' THEN client_type='WEB' AND client_id='iam-admin-web'
                ELSE tenant_id IS NOT NULL AND client_id <> 'iam-admin-web' END)
);
CREATE INDEX refresh_owner ON iam_refresh_session(account_id,status);
CREATE INDEX refresh_expiry ON iam_refresh_session(idle_expires_at);
CREATE INDEX refresh_client ON iam_refresh_session(client_id,status);

-- 版本快照和绝对期限只在建会话时写。轮换先消费再插入。清理按所属会话终态，
-- 绝不能按单条 token 到期删除活跃会话的历史哈希。
CREATE TABLE iam_refresh_token (
    token_hash text PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    session_id uuid NOT NULL REFERENCES iam_refresh_session,
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
    consumed_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX rt_history ON iam_refresh_token(session_id);
CREATE UNIQUE INDEX rt_current ON iam_refresh_token(session_id) WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- V2 support。guard_id 对应 operation_id，非外键，释放后仍允许重试。
CREATE TABLE iam_auth_state_guard (
    state_key text PRIMARY KEY,
    operation_id uuid NOT NULL,
    recovering boolean NOT NULL DEFAULT false,
    existed_before boolean,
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
    authentication_method text NOT NULL DEFAULT 'UNKNOWN'
    CHECK (authentication_method IN ('UNKNOWN','PASSWORD','SMS_CODE','INVITATION')),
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
-- V3 另由引导器读取外置凭证，初始化 iam-admin-web、首位强制改密的超级管理员及签名密钥。

-- V4 刷新会话归档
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

CREATE TABLE iam_tenant_invitation (
    invitation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES iam_tenant,
    phone text NOT NULL CHECK (phone ~ '^[0-9]{11}$'),
    member_name text CHECK (member_name ~ '[^[:space:]]'),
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

-- V10 仅标识本次入企，移除时保留，历史邀请不可再次授予基础访问。
ALTER TABLE iam_account_tenant ADD COLUMN join_invitation_id uuid UNIQUE REFERENCES iam_tenant_invitation(invitation_id);

-- V11 一次入企可定向多个产品，按邀请时的顺序展示。此表不保存员工的当前权限。
CREATE TABLE iam_invitation_product (
    invitation_id uuid NOT NULL REFERENCES iam_tenant_invitation,
    product_id uuid NOT NULL REFERENCES iam_product,
    position integer NOT NULL CHECK (position > 0),
    PRIMARY KEY (invitation_id, product_id),
    UNIQUE (invitation_id, position)
);

-- V12 只扩表。两处旧外键、旧唯一性和全部历史记录仍然保留。
ALTER TABLE iam_account_tenant ADD CONSTRAINT membership_identity UNIQUE (id,account_id,tenant_id);
ALTER TABLE iam_recent_tenant ADD COLUMN membership_id uuid;
ALTER TABLE iam_refresh_session ADD COLUMN membership_id uuid;
ALTER TABLE iam_refresh_session_archive ADD COLUMN membership_id uuid;
ALTER TABLE iam_audit_log
    ADD COLUMN membership_id uuid,
    ADD COLUMN subject_account_id uuid,
    ADD COLUMN product_id uuid,
    ADD COLUMN before_version iam_version,
    ADD COLUMN after_version iam_version;

CREATE INDEX recent_membership ON iam_recent_tenant(membership_id);
CREATE INDEX refresh_membership ON iam_refresh_session(membership_id,status,session_id)
    WHERE membership_id IS NOT NULL;
CREATE INDEX audit_membership ON iam_audit_log(tenant_id,membership_id,created_at DESC,id)
    WHERE membership_id IS NOT NULL;

-- V13 入企永久保留原关系，新任期另建一行。
ALTER TABLE iam_recent_tenant ADD CONSTRAINT recent_membership_fk
    FOREIGN KEY (membership_id,account_id,tenant_id) REFERENCES iam_account_tenant(id,account_id,tenant_id) NOT VALID;
ALTER TABLE iam_refresh_session ADD CONSTRAINT refresh_membership_fk
    FOREIGN KEY (membership_id,account_id,tenant_id) REFERENCES iam_account_tenant(id,account_id,tenant_id) NOT VALID;
ALTER TABLE iam_recent_tenant VALIDATE CONSTRAINT recent_membership_fk;
ALTER TABLE iam_refresh_session VALIDATE CONSTRAINT refresh_membership_fk;
ALTER TABLE iam_recent_tenant ALTER COLUMN membership_id SET NOT NULL;
ALTER TABLE iam_recent_tenant DROP CONSTRAINT iam_recent_tenant_account_id_tenant_id_fkey;
ALTER TABLE iam_refresh_session DROP CONSTRAINT iam_refresh_session_account_id_tenant_id_fkey;
ALTER TABLE iam_account_tenant DROP CONSTRAINT iam_account_tenant_account_id_tenant_id_key;
CREATE UNIQUE INDEX membership_one_current ON iam_account_tenant(account_id,tenant_id) WHERE status <> 'REMOVED';
CREATE INDEX membership_history ON iam_account_tenant(tenant_id,account_id,joined_at DESC,id DESC);

-- V14 缺少任期的旧租户会话只能保持撤销。平台会话不能绑定关系。
ALTER TABLE iam_refresh_session ADD CONSTRAINT refresh_session_membership_scope CHECK (
    (tenant_id IS NOT NULL OR membership_id IS NULL)
    AND (tenant_id IS NULL OR membership_id IS NOT NULL OR status='REVOKED')
) NOT VALID;
ALTER TABLE iam_refresh_session VALIDATE CONSTRAINT refresh_session_membership_scope;

-- V15 产品管理员保留名单和独立版本。
ALTER TABLE iam_tenant_subscription
    ADD COLUMN roster_version iam_version NOT NULL DEFAULT 1;

CREATE TABLE iam_product_admin (
    tenant_id uuid NOT NULL,
    product_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    account_id uuid NOT NULL,
    admin_version iam_version NOT NULL,
    granted_at timestamptz NOT NULL,
    granted_by uuid NOT NULL REFERENCES iam_account(account_id),
    revoked_at timestamptz,
    revoked_by uuid REFERENCES iam_account(account_id),
    PRIMARY KEY (tenant_id,product_id,membership_id),
    FOREIGN KEY (tenant_id,product_id)
        REFERENCES iam_tenant_subscription(tenant_id,product_id),
    FOREIGN KEY (membership_id,account_id,tenant_id)
        REFERENCES iam_account_tenant(id,account_id,tenant_id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX product_admin_member
    ON iam_product_admin(membership_id,product_id) WHERE revoked_at IS NULL;

-- 登录时的历史快照，解绑不影响会话，既有会话不回填。
ALTER TABLE iam_refresh_session ADD COLUMN wechat_binding_id uuid;
ALTER TABLE iam_refresh_session ADD CONSTRAINT refresh_wechat_binding_scope
    CHECK (wechat_binding_id IS NULL OR client_type='WECHAT_MINI');
