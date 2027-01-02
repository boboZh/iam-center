-- 交互认证与变更共用递增序列，刷新、静默授权、切企不生成新认证序号。
CREATE SEQUENCE iam_authn_order;
CREATE TABLE iam_authz_state (
  tenant_id uuid NOT NULL, membership_id uuid NOT NULL, product_id uuid NOT NULL REFERENCES iam_permission_domain,
  authz_version iam_version NOT NULL DEFAULT 1,
  reauth_floor bigint NOT NULL DEFAULT 0 CHECK (reauth_floor>=0),
  PRIMARY KEY (tenant_id,membership_id,product_id),
  FOREIGN KEY (tenant_id,membership_id) REFERENCES iam_account_tenant(tenant_id,id)
);
ALTER TABLE iam_sso_session ADD COLUMN authn_seq bigint NOT NULL DEFAULT 0 CHECK (authn_seq>=0);
ALTER TABLE iam_refresh_session ADD COLUMN authn_seq bigint NOT NULL DEFAULT 0 CHECK (authn_seq>=0),
  ADD COLUMN authz_version iam_version;
CREATE INDEX refresh_product_member ON iam_refresh_session(tenant_id,membership_id,audience,session_id)
  WHERE status='ACTIVE';
