-- V14 缺少任期的旧租户会话只能保持撤销。平台会话不能绑定关系。
ALTER TABLE iam_refresh_session ADD CONSTRAINT refresh_session_membership_scope CHECK (
    (tenant_id IS NOT NULL OR membership_id IS NULL)
    AND (tenant_id IS NULL OR membership_id IS NOT NULL OR status='REVOKED')
) NOT VALID;
ALTER TABLE iam_refresh_session VALIDATE CONSTRAINT refresh_session_membership_scope;
