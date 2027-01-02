CREATE TABLE iam_member_grant (
  tenant_id uuid NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(),
  membership_id uuid NOT NULL, role_id uuid NOT NULL, product_id uuid NOT NULL,
  revision iam_version NOT NULL DEFAULT 1, granted_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz,
  PRIMARY KEY (tenant_id,id),
  UNIQUE (tenant_id,id,product_id),
  FOREIGN KEY (tenant_id,membership_id) REFERENCES iam_account_tenant(tenant_id,id),
  FOREIGN KEY (tenant_id,role_id,product_id) REFERENCES iam_role_domain,
  CHECK (revoked_at IS NULL OR revoked_at>=granted_at)
);
CREATE UNIQUE INDEX grant_current ON iam_member_grant(tenant_id,membership_id,product_id,role_id) WHERE revoked_at IS NULL;
CREATE INDEX grant_holders ON iam_member_grant(tenant_id,role_id,product_id,membership_id) WHERE revoked_at IS NULL;
CREATE TABLE iam_grant_node (
  tenant_id uuid NOT NULL, grant_id uuid NOT NULL, product_id uuid NOT NULL, node_id uuid NOT NULL,
  purpose text NOT NULL CHECK (purpose IN ('USE','ASSIGN')),
  PRIMARY KEY (tenant_id,grant_id,purpose,node_id),
  FOREIGN KEY (tenant_id,grant_id,product_id) REFERENCES iam_member_grant(tenant_id,id,product_id),
  FOREIGN KEY (tenant_id,node_id) REFERENCES iam_org_node(tenant_id,id),
  CHECK (purpose='USE' OR product_id='00000000-0000-0000-0000-000000000001')
);
CREATE INDEX grant_node_reverse ON iam_grant_node(tenant_id,node_id,purpose,grant_id);
-- 源角色必须包含公共管理域；仅表达受托人可分配的目标业务角色/产品，禁止再委派管理域角色。
CREATE TABLE iam_delegated_role (
  tenant_id uuid NOT NULL, source_role_id uuid NOT NULL,
  source_domain uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001'
    CHECK (source_domain='00000000-0000-0000-0000-000000000001'),
  target_role_id uuid NOT NULL, product_id uuid NOT NULL,
  PRIMARY KEY (tenant_id,source_role_id,target_role_id,product_id),
  CHECK (source_role_id<>target_role_id),
  CHECK (product_id<>'00000000-0000-0000-0000-000000000001'),
  FOREIGN KEY (tenant_id,source_role_id,source_domain) REFERENCES iam_role_domain,
  FOREIGN KEY (tenant_id,target_role_id,product_id) REFERENCES iam_role_domain
);
