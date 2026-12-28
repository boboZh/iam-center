-- 登录时的历史快照，解绑不影响会话，既有会话不回填。
ALTER TABLE iam_refresh_session ADD COLUMN wechat_binding_id uuid;
ALTER TABLE iam_refresh_session ADD CONSTRAINT refresh_wechat_binding_scope
    CHECK (wechat_binding_id IS NULL OR client_type='WECHAT_MINI');
