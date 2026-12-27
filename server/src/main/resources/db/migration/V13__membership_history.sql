-- 只允许两处已知外键依赖旧唯一性。切换期间须暂停旧版读写。
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM iam_recent_tenant r
        LEFT JOIN iam_account_tenant m ON (m.id,m.account_id,m.tenant_id)=(r.membership_id,r.account_id,r.tenant_id)
        WHERE m.id IS NULL
    ) THEN
        RAISE EXCEPTION 'Invalid tenant preference membership';
    END IF;
    IF (SELECT count(*) FROM pg_constraint
        WHERE contype='f' AND conindid='iam_account_tenant_account_id_tenant_id_key'::regclass) <> 2 THEN
        RAISE EXCEPTION 'Unexpected membership foreign keys';
    END IF;
END $$;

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
