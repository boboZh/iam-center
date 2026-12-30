-- 设计验证用，PostgreSQL 16。只在空库应用 ../iam-v1.sql 后执行。
-- 本文件不属于 Flyway 迁移路径。没有在用环境的数据修复或删除语句。
-- 第一轮（M1/M2/M4）共 17 张表；M3 扫码入企相关表单独后置。
BEGIN;
ALTER TABLE iam_account_tenant ADD UNIQUE (tenant_id,id);

CREATE TABLE iam_org_state (
  tenant_id uuid PRIMARY KEY REFERENCES iam_tenant,
  org_authz_version iam_version NOT NULL DEFAULT 1,
  org_directory_version iam_version NOT NULL DEFAULT 1,
  policy_revision iam_version NOT NULL DEFAULT 1
);
CREATE TABLE iam_org_node (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES iam_org_state,
  parent_id uuid,
  kind text NOT NULL CHECK (kind IN ('HQ','REGION','AREA','DEPARTMENT','STORE')),
  name varchar(100) NOT NULL CHECK (btrim(name)<>''),
  status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED','ARCHIVED')),
  revision iam_version NOT NULL DEFAULT 1,
  directory_version iam_version NOT NULL DEFAULT 1,
  UNIQUE (tenant_id,id), UNIQUE (tenant_id,id,kind),
  FOREIGN KEY (tenant_id,parent_id) REFERENCES iam_org_node(tenant_id,id),
  CHECK ((parent_id IS NULL) = (kind='HQ')),
  CHECK (kind<>'HQ' OR status='ACTIVE'),
  CHECK (parent_id<>id)
);
CREATE UNIQUE INDEX org_hq ON iam_org_node(tenant_id) WHERE kind='HQ';
CREATE INDEX org_children ON iam_org_node(tenant_id,parent_id,name,id);
CREATE INDEX org_directory_delta ON iam_org_node(tenant_id,directory_version,id);
CREATE TABLE iam_store (
  tenant_id uuid NOT NULL,
  store_id uuid NOT NULL,
  kind text NOT NULL DEFAULT 'STORE' CHECK (kind='STORE'),
  store_code varchar(64) NOT NULL CHECK (store_code=btrim(store_code) AND store_code<>''),
  address varchar(500) CHECK (address IS NULL OR btrim(address)<>''),
  lifecycle_stage text NOT NULL CHECK (lifecycle_stage IN ('PREPARING','RAMP_UP','REGULAR')),
  planned_opening_date date CHECK (planned_opening_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
  actual_opening_date date CHECK (actual_opening_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
  PRIMARY KEY (tenant_id,store_id),
  FOREIGN KEY (tenant_id,store_id,kind) REFERENCES iam_org_node(tenant_id,id,kind)
);
CREATE UNIQUE INDEX store_code_ci ON iam_store(tenant_id,lower(store_code));
-- 服务层先锁 org_state，随后在新的 READ COMMITTED 语句中检查并写树。
CREATE FUNCTION iam_check_node() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  check_parent boolean := (TG_OP='INSERT');
BEGIN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION 'archive only' USING ERRCODE='23514'; END IF;
  IF TG_TABLE_NAME='iam_store' THEN
    IF (NEW.tenant_id,NEW.store_id) IS DISTINCT FROM (OLD.tenant_id,OLD.store_id)
      THEN RAISE EXCEPTION 'immutable store' USING ERRCODE='23514'; END IF;
    IF EXISTS (SELECT FROM iam_org_node WHERE tenant_id=OLD.tenant_id AND id=OLD.store_id AND status='ARCHIVED')
      THEN RAISE EXCEPTION 'archived node is terminal' USING ERRCODE='23514'; END IF;
    RETURN NEW;
  END IF;
  IF TG_OP='UPDATE' THEN
    IF OLD.status='ARCHIVED'
      THEN RAISE EXCEPTION 'archived node is terminal' USING ERRCODE='23514'; END IF;
    IF (NEW.tenant_id,NEW.id,NEW.kind) IS DISTINCT FROM (OLD.tenant_id,OLD.id,OLD.kind)
      THEN RAISE EXCEPTION 'immutable node' USING ERRCODE='23514'; END IF;
    check_parent := (NEW.parent_id IS DISTINCT FROM OLD.parent_id);
  END IF;
  IF check_parent THEN
    IF EXISTS (WITH RECURSIVE ancestors AS (
        SELECT id,parent_id,kind FROM iam_org_node WHERE tenant_id=NEW.tenant_id AND id=NEW.parent_id
        UNION SELECT n.id,n.parent_id,n.kind FROM iam_org_node n JOIN ancestors a ON n.id=a.parent_id
        WHERE n.tenant_id=NEW.tenant_id)
      SELECT FROM ancestors WHERE id=NEW.id OR kind='STORE')
      THEN RAISE EXCEPTION 'invalid ancestor' USING ERRCODE='23514'; END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER org_guard BEFORE INSERT OR UPDATE OR DELETE ON iam_org_node
  FOR EACH ROW EXECUTE FUNCTION iam_check_node();
CREATE TRIGGER store_guard BEFORE UPDATE OR DELETE ON iam_store
  FOR EACH ROW EXECUTE FUNCTION iam_check_node();

CREATE TABLE iam_member_node (
  tenant_id uuid NOT NULL, membership_id uuid NOT NULL, node_id uuid NOT NULL,
  relation text NOT NULL CHECK (relation IN ('BELONG','MANAGE')),
  PRIMARY KEY (tenant_id,membership_id,relation,node_id),
  FOREIGN KEY (tenant_id,membership_id) REFERENCES iam_account_tenant(tenant_id,id),
  FOREIGN KEY (tenant_id,node_id) REFERENCES iam_org_node(tenant_id,id)
);
CREATE INDEX member_node_reverse ON iam_member_node(tenant_id,node_id,relation,membership_id);

-- 管理域只在权限目录保留一个 ID，不产生虚假产品或订阅。
CREATE TABLE iam_permission_domain (
  product_id uuid PRIMARY KEY,
  business_product_id uuid UNIQUE REFERENCES iam_product(id),
  catalog_version iam_version NOT NULL,
  CHECK (CASE WHEN business_product_id IS NULL
         THEN product_id='00000000-0000-0000-0000-000000000001'
         ELSE product_id=business_product_id AND product_id<>'00000000-0000-0000-0000-000000000001' END)
);
INSERT INTO iam_permission_domain VALUES ('00000000-0000-0000-0000-000000000001',NULL,1);
CREATE TYPE iam_range_kind AS ENUM ('TENANT','ORG_SUBTREE','ASSIGNED_STORES','OWN_STORES','SELF');
CREATE TABLE iam_permission (
  product_id uuid NOT NULL REFERENCES iam_permission_domain,
  permission_code varchar(100) NOT NULL CHECK (permission_code ~ '^[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+$'),
  name varchar(100) NOT NULL CHECK (btrim(name)<>''),
  module varchar(100) NOT NULL CHECK (btrim(module)<>''),
  clients text[] NOT NULL CHECK (cardinality(clients)>0 AND clients <@ ARRAY['WEB','WECHAT_MINI','SERVER']),
  scope_kind text NOT NULL CHECK (scope_kind IN ('TENANT','REGION','STORE','RESOURCE','DELEGATED')),
  qualification boolean NOT NULL, configurable boolean NOT NULL,
  status text NOT NULL CHECK (status IN ('ACTIVE','RETIRED')),
  PRIMARY KEY (product_id,permission_code),
  CHECK (scope_kind<>'DELEGATED' OR product_id='00000000-0000-0000-0000-000000000001')
);
CREATE TABLE iam_catalog_release (
  product_id uuid NOT NULL REFERENCES iam_permission_domain, version iam_version NOT NULL,
  manifest jsonb NOT NULL, request_id uuid NOT NULL, published_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(product_id,version)
);
CREATE TABLE iam_role_template (
  template_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  product_id uuid NOT NULL, version iam_version NOT NULL,
  template_code varchar(64) NOT NULL CHECK (btrim(template_code)<>''),
  name varchar(100) NOT NULL CHECK (btrim(name)<>''),
  scope_type iam_range_kind NOT NULL,
  UNIQUE (product_id,version,template_code), UNIQUE (template_id,product_id),
  FOREIGN KEY(product_id,version) REFERENCES iam_catalog_release
);
CREATE TABLE iam_template_permission (
  template_id uuid NOT NULL, product_id uuid NOT NULL, permission_code varchar(100) NOT NULL,
  PRIMARY KEY(template_id,permission_code),
  FOREIGN KEY(template_id,product_id) REFERENCES iam_role_template(template_id,product_id),
  FOREIGN KEY(product_id,permission_code) REFERENCES iam_permission
);
CREATE TABLE iam_access_role (
  tenant_id uuid NOT NULL REFERENCES iam_org_state, id uuid NOT NULL DEFAULT gen_random_uuid(),
  name varchar(100) NOT NULL CHECK (name=btrim(name) AND name<>''),
  kind text NOT NULL CHECK (kind IN ('BUILTIN','CUSTOM')),
  builtin_product_id uuid REFERENCES iam_permission_domain,
  builtin_template_code varchar(64),
  status iam_status NOT NULL DEFAULT 'ACTIVE', revision iam_version NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id,id),
  CHECK ((kind='BUILTIN') = (builtin_product_id IS NOT NULL AND builtin_template_code IS NOT NULL))
);
CREATE UNIQUE INDEX access_role_custom_name ON iam_access_role(tenant_id,lower(name)) WHERE kind='CUSTOM';
CREATE UNIQUE INDEX access_role_builtin_key ON iam_access_role(tenant_id,builtin_product_id,builtin_template_code) WHERE kind='BUILTIN';
CREATE TABLE iam_role_domain (
  tenant_id uuid NOT NULL, role_id uuid NOT NULL, product_id uuid NOT NULL REFERENCES iam_permission_domain,
  template_id uuid, scope_type iam_range_kind NOT NULL,
  PRIMARY KEY (tenant_id,role_id,product_id),
  FOREIGN KEY (tenant_id,role_id) REFERENCES iam_access_role,
  FOREIGN KEY (template_id,product_id) REFERENCES iam_role_template(template_id,product_id)
);
CREATE TABLE iam_role_permission (
  tenant_id uuid NOT NULL, role_id uuid NOT NULL, product_id uuid NOT NULL, permission_code varchar(100) NOT NULL,
  PRIMARY KEY (tenant_id,role_id,product_id,permission_code),
  FOREIGN KEY (tenant_id,role_id,product_id) REFERENCES iam_role_domain,
  FOREIGN KEY (product_id,permission_code) REFERENCES iam_permission
);
CREATE INDEX role_permission_reverse ON iam_role_permission(product_id,permission_code,tenant_id,role_id);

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

ALTER TABLE iam_audit_log
  ADD COLUMN before_state jsonb,
  ADD COLUMN after_state jsonb,
  ADD COLUMN affected_summary jsonb;

CREATE TABLE iam_command_result (
  principal text NOT NULL, operation text NOT NULL, request_key uuid NOT NULL,
  body_digest text NOT NULL, resource_id uuid NOT NULL, revision iam_version NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(principal,operation,request_key)
);
CREATE INDEX command_age ON iam_command_result(created_at);
COMMIT;
