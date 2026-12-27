-- 停写并排空旧节点后执行。任何失败均由 Flyway 回滚，禁止手工清除 guard。
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM generate_series(1,11) v
        WHERE NOT EXISTS (SELECT FROM flyway_schema_history h WHERE h.version=v::text AND h.success)
    ) THEN
        RAISE EXCEPTION 'V12 requires complete V1-V11 history';
    END IF;
    IF EXISTS (SELECT FROM iam_auth_state_guard)
       OR EXISTS (SELECT FROM iam_auth_state_outbox WHERE guard_id IS NOT NULL OR state_key LIKE 'iam:membership:%') THEN
        RAISE EXCEPTION 'Drain authorization guards and membership outbox before V12';
    END IF;
    IF EXISTS (SELECT FROM iam_account_tenant GROUP BY account_id,tenant_id HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'Ambiguous pre-V12 membership';
    END IF;
    IF EXISTS (SELECT FROM iam_recent_tenant r LEFT JOIN iam_account_tenant m USING(account_id,tenant_id)
               WHERE m.id IS NULL) THEN
        RAISE EXCEPTION 'Orphan tenant preference';
    END IF;
    IF EXISTS (SELECT FROM iam_refresh_session s LEFT JOIN iam_account_tenant m USING(account_id,tenant_id)
               WHERE s.tenant_id IS NOT NULL AND m.id IS NULL) THEN
        RAISE EXCEPTION 'Orphan tenant session';
    END IF;
END $$;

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

-- 偏好只用于排序，保留已移除的原行以识别失效偏好，不刷新 updated_at。
UPDATE iam_recent_tenant r SET membership_id=m.id
FROM iam_account_tenant m WHERE m.account_id=r.account_id AND m.tenant_id=r.tenant_id;

-- 旧关系曾原地恢复，绝不据此推断会话或归档的任期。保留已有撤销与消费证据。
UPDATE iam_refresh_session SET status='REVOKED', revoked_at=now(), revoke_reason='MEMBERSHIP_MIGRATION'
WHERE tenant_id IS NOT NULL AND membership_id IS NULL AND status='ACTIVE';

UPDATE iam_refresh_token r SET revoked_at=now()
FROM iam_refresh_session s
WHERE r.session_id=s.session_id AND s.tenant_id IS NOT NULL AND s.membership_id IS NULL
  AND r.revoked_at IS NULL;

INSERT INTO iam_auth_state_outbox(state_key)
SELECT 'iam:session:state:' || session_id::text FROM iam_refresh_session
WHERE tenant_id IS NOT NULL AND membership_id IS NULL AND status='REVOKED'
ON CONFLICT (state_key) DO UPDATE SET retry_count=0, next_retry_at=now(), last_error=NULL, updated_at=clock_timestamp();
