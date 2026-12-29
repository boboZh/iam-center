-- V2 新环境。沿用任职 ID，所属与管辖均不得引用其他租户的数据。
ALTER TABLE iam_account_tenant ADD CONSTRAINT membership_tenant_identity UNIQUE (tenant_id, id);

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
    name varchar(100) NOT NULL CHECK (name ~ '[^[:space:]]'),
    status text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED','ARCHIVED')),
    revision iam_version NOT NULL DEFAULT 1,
    directory_version iam_version NOT NULL DEFAULT 1,
    UNIQUE (tenant_id,id),
    UNIQUE (tenant_id,id,kind),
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
    store_code varchar(64) NOT NULL CHECK (store_code<>'' AND store_code !~ '^[[:space:]]|[[:space:]]$'),
    address varchar(500) CHECK (address IS NULL OR address ~ '[^[:space:]]'),
    lifecycle_stage text NOT NULL CHECK (lifecycle_stage IN ('PREPARING','RAMP_UP','REGULAR')),
    planned_opening_date date CHECK (planned_opening_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    actual_opening_date date CHECK (actual_opening_date BETWEEN DATE '0001-01-01' AND DATE '9999-12-31'),
    PRIMARY KEY (tenant_id,store_id),
    FOREIGN KEY (tenant_id,store_id,kind) REFERENCES iam_org_node(tenant_id,id,kind)
);
CREATE UNIQUE INDEX store_code_ci ON iam_store(tenant_id,lower(store_code));

-- 结构写由调用方先锁租户状态，再在新的 READ COMMITTED 语句中变更单个节点。
-- 不级联覆写子节点状态，查询侧沿祖先链计算有效状态。
CREATE FUNCTION iam_guard_org_node() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'archive only' USING ERRCODE='23514';
    END IF;
    IF TG_OP='UPDATE' THEN
        IF OLD.status='ARCHIVED' OR
           (NEW.tenant_id,NEW.id,NEW.kind) IS DISTINCT FROM (OLD.tenant_id,OLD.id,OLD.kind) THEN
            RAISE EXCEPTION 'immutable node' USING ERRCODE='23514';
        END IF;
        IF NEW.parent_id IS NOT DISTINCT FROM OLD.parent_id THEN
            RETURN NEW;
        END IF;
    END IF;
    IF EXISTS (
        WITH RECURSIVE ancestors AS (
            SELECT id,parent_id,kind,status FROM iam_org_node
            WHERE tenant_id=NEW.tenant_id AND id=NEW.parent_id
            UNION
            SELECT n.id,n.parent_id,n.kind,n.status FROM iam_org_node n
            JOIN ancestors a ON n.id=a.parent_id WHERE n.tenant_id=NEW.tenant_id
        )
        SELECT FROM ancestors WHERE id=NEW.id OR kind='STORE' OR status<>'ACTIVE'
    ) THEN
        RAISE EXCEPTION 'invalid ancestor' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER org_guard BEFORE INSERT OR UPDATE OR DELETE ON iam_org_node
    FOR EACH ROW EXECUTE FUNCTION iam_guard_org_node();

CREATE FUNCTION iam_guard_store() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        RAISE EXCEPTION 'archive only' USING ERRCODE='23514';
    END IF;
    IF TG_OP='UPDATE' AND (OLD.tenant_id,OLD.store_id) IS DISTINCT FROM (NEW.tenant_id,NEW.store_id) THEN
        RAISE EXCEPTION 'immutable store' USING ERRCODE='23514';
    END IF;
    PERFORM FROM iam_org_node WHERE tenant_id=NEW.tenant_id AND id=NEW.store_id
        AND status<>'ARCHIVED' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing or archived store' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER store_guard BEFORE INSERT OR UPDATE OR DELETE ON iam_store
    FOR EACH ROW EXECUTE FUNCTION iam_guard_store();

-- 先写节点，后写门店资料。在事务提交时禁止遗漏后者。
CREATE FUNCTION iam_require_store_details() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM iam_store WHERE (tenant_id,store_id)=(NEW.tenant_id,NEW.id)) THEN
        RAISE EXCEPTION 'missing store details' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER store_details AFTER INSERT ON iam_org_node
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.kind='STORE')
    EXECUTE FUNCTION iam_require_store_details();

CREATE TABLE iam_member_node (
    tenant_id uuid NOT NULL,
    membership_id uuid NOT NULL,
    node_id uuid NOT NULL,
    relation text NOT NULL CHECK (relation IN ('BELONG','MANAGE')),
    PRIMARY KEY (tenant_id,membership_id,relation,node_id),
    FOREIGN KEY (tenant_id,membership_id) REFERENCES iam_account_tenant(tenant_id,id),
    FOREIGN KEY (tenant_id,node_id) REFERENCES iam_org_node(tenant_id,id)
);
CREATE INDEX member_node_reverse ON iam_member_node(tenant_id,node_id,relation,membership_id);
