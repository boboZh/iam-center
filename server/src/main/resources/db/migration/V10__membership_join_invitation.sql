-- V10 仅标识本次入企，移除时清空，历史邀请不可再次授予基础访问。
ALTER TABLE iam_account_tenant ADD COLUMN join_invitation_id uuid UNIQUE REFERENCES iam_tenant_invitation(invitation_id);
