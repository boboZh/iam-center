ALTER TABLE iam_product ADD CONSTRAINT product_not_public_domain CHECK (id <> '00000000-0000-0000-0000-000000000001');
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

-- 公共域不经过业务发布入口。保留与业务清单相同的可追溯版本。
INSERT INTO iam_permission
SELECT '00000000-0000-0000-0000-000000000001', code, name, module,
       ARRAY['WEB'], 'DELEGATED', false, true, 'ACTIVE'
FROM (VALUES
    ('org.read', '查看组织与门店', '组织与门店'),
    ('org.create', '创建节点与门店', '组织与门店'),
    ('org.update', '编辑节点与门店', '组织与门店'),
    ('org.move', '调整所属组织', '组织与门店'),
    ('org.status', '启停或归档节点', '组织与门店'),
    ('member.read', '查看成员与访问明细', '成员与授权'),
    ('member.assign', '调整归属与管辖', '成员与授权'),
    ('role.read', '查看角色与权限目录', '角色目录'),
    ('grant.assign', '分配或编辑授权', '成员与授权'),
    ('grant.revoke', '撤销授权', '成员与授权')
) AS seed(code, name, module);

INSERT INTO iam_catalog_release(product_id, version, request_id, manifest)
SELECT product_id, 1, gen_random_uuid(), jsonb_build_object(
    'version', 1, 'templates', '[]'::jsonb,
    'permissions', jsonb_agg(to_jsonb(p) - 'product_id' - 'status' ORDER BY permission_code))
FROM iam_permission p GROUP BY product_id;
