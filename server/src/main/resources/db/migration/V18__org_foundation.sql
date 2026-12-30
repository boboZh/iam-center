-- V2 新环境由建租事务初始化状态和总部，不推断既有租户的组织关系。
ALTER TABLE iam_account_tenant ADD CONSTRAINT membership_tenant_id UNIQUE (tenant_id, id);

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
    kind text NOT NULL CHECK (kind IN ('HQ', 'REGION', 'AREA', 'DEPARTMENT', 'STORE')),
    name varchar(100) NOT NULL CHECK (name ~ '[^[:space:]]'),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED', 'ARCHIVED')),
    revision iam_version NOT NULL DEFAULT 1,
    directory_version iam_version NOT NULL DEFAULT 1,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, id, kind),
    FOREIGN KEY (tenant_id, parent_id) REFERENCES iam_org_node(tenant_id, id),
    CHECK ((parent_id IS NULL) = (kind = 'HQ')),
    CHECK (kind <> 'HQ' OR status = 'ACTIVE'),
    CHECK (parent_id <> id)
);
CREATE UNIQUE INDEX org_hq ON iam_org_node(tenant_id) WHERE kind = 'HQ';
CREATE INDEX org_children ON iam_org_node(tenant_id, parent_id, name, id);
CREATE INDEX org_directory_delta ON iam_org_node(tenant_id, directory_version, id);

CREATE TABLE iam_store (
    tenant_id uuid NOT NULL,
    store_id uuid NOT NULL,
    kind text NOT NULL DEFAULT 'STORE' CHECK (kind = 'STORE'),
    store_code varchar(64) NOT NULL CHECK (store_code <> ''),
    address varchar(500) CHECK (address ~ '[^[:space:]]'),
    lifecycle_stage text NOT NULL CHECK (lifecycle_stage IN ('PREPARING', 'RAMP_UP', 'REGULAR')),
    planned_opening_date date CHECK (planned_opening_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    actual_opening_date date CHECK (actual_opening_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    PRIMARY KEY (tenant_id, store_id),
    FOREIGN KEY (tenant_id, store_id, kind) REFERENCES iam_org_node(tenant_id, id, kind)
);
CREATE UNIQUE INDEX store_code_ci ON iam_store(tenant_id, lower(store_code));

CREATE TABLE iam_member_node (
    tenant_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    node_id uuid NOT NULL,
    relation text NOT NULL CHECK (relation IN ('BELONG', 'MANAGE')),
    PRIMARY KEY (tenant_id, membership_id, relation, node_id),
    FOREIGN KEY (tenant_id, membership_id) REFERENCES iam_account_tenant(tenant_id, id),
    FOREIGN KEY (tenant_id, node_id) REFERENCES iam_org_node(tenant_id, id)
);
CREATE INDEX member_node_reverse ON iam_member_node(tenant_id, node_id, relation, membership_id);

CREATE FUNCTION iam_guard_org_node() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'archive only' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status = 'ARCHIVED' THEN
            RAISE EXCEPTION 'archived node is terminal' USING ERRCODE = '23514';
        END IF;
        IF (NEW.tenant_id, NEW.id, NEW.kind) IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.kind) THEN
            RAISE EXCEPTION 'immutable node identity' USING ERRCODE = '23514';
        END IF;
        IF (NEW.parent_id, NEW.status) IS NOT DISTINCT FROM (OLD.parent_id, OLD.status) THEN
            RETURN NEW;
        END IF;
    END IF;

    -- 结构写按租户串行，资料编辑不取结构锁。应用仍须在读树前先锁状态行。
    PERFORM FROM iam_org_state WHERE tenant_id = NEW.tenant_id FOR NO KEY UPDATE;
    RETURN NEW;
END $$;
CREATE TRIGGER org_guard BEFORE INSERT OR UPDATE OR DELETE ON iam_org_node
    FOR EACH ROW EXECUTE FUNCTION iam_guard_org_node();

-- 语句结束时再查祖先，覆盖同一语句内先写子节点、后写父节点的情况。
CREATE FUNCTION iam_check_org_parent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.parent_id IS NOT DISTINCT FROM OLD.parent_id THEN
        RETURN NULL;
    END IF;
    IF EXISTS (
        WITH RECURSIVE ancestors AS (
            SELECT id, parent_id, kind, status FROM iam_org_node
            WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_id
            UNION
            SELECT n.id, n.parent_id, n.kind, n.status
            FROM iam_org_node n JOIN ancestors a ON n.id = a.parent_id
            WHERE n.tenant_id = NEW.tenant_id
        )
        SELECT FROM ancestors WHERE id = NEW.id OR kind = 'STORE' OR status <> 'ACTIVE'
    ) THEN
        RAISE EXCEPTION 'invalid org ancestor' USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER org_parent_guard AFTER INSERT OR UPDATE OF parent_id ON iam_org_node
    FOR EACH ROW WHEN (NEW.parent_id IS NOT NULL) EXECUTE FUNCTION iam_check_org_parent();

CREATE FUNCTION iam_guard_store() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    node_status text;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'archive only' USING ERRCODE = '23514';
    END IF;
    IF TG_OP = 'UPDATE' AND (NEW.tenant_id, NEW.store_id) IS DISTINCT FROM (OLD.tenant_id, OLD.store_id) THEN
        RAISE EXCEPTION 'immutable store identity' USING ERRCODE = '23514';
    END IF;
    SELECT status INTO node_status FROM iam_org_node
    WHERE tenant_id = NEW.tenant_id AND id = NEW.store_id FOR SHARE;
    IF node_status = 'ARCHIVED' THEN
        RAISE EXCEPTION 'archived store is terminal' USING ERRCODE = '23514';
    END IF;
    -- 按 Unicode White_Space 去首尾空白，保留展示大小写和中间空格。
    NEW.store_code := btrim(NEW.store_code,
        U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000');
    RETURN NEW;
END $$;
CREATE TRIGGER store_guard BEFORE INSERT OR UPDATE OR DELETE ON iam_store
    FOR EACH ROW EXECUTE FUNCTION iam_guard_store();
