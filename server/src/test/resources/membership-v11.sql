INSERT INTO iam_account(username,password_hash,display_name,account_type)
VALUES ('acme_admin','admin-hash','Admin','TENANT_ADMIN');
INSERT INTO iam_account(phone,password_hash,display_name,account_type)
VALUES ('13800002001','old-hash','Employee','PERSONAL'), ('13800002002',NULL,'Former','PERSONAL');
INSERT INTO iam_tenant(tenant_code,tenant_name) VALUES ('acme','Acme');
INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','Form');
INSERT INTO iam_tenant_subscription(tenant_id,product_id,starts_at)
SELECT tenant_id,id,now() FROM iam_tenant CROSS JOIN iam_product;
INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
SELECT account_id,'WECHAT_MINI','wx-test','test-open' FROM iam_account WHERE display_name='Employee';
INSERT INTO iam_client_metadata(registered_client_id,product_id,client_type,wechat_app_id,
                                wechat_app_secret_ciphertext,wechat_app_secret_key_version)
SELECT id,(SELECT id FROM iam_product),'WECHAT_MINI','wx-test',repeat('x',40),1
FROM oauth2_registered_client WHERE client_id<>'iam-admin-web';
INSERT INTO iam_tenant_invitation(tenant_id,phone,token_hash,inviter_account_id,status,accepted_account_id,accepted_at)
SELECT tenant_id,phone,repeat(right(phone,1),64),(SELECT account_id FROM iam_account WHERE username='acme_admin'),
       'ACCEPTED',account_id,now()
FROM iam_account CROSS JOIN iam_tenant WHERE account_type='PERSONAL';
INSERT INTO iam_invitation_product SELECT invitation_id,id,1 FROM iam_tenant_invitation CROSS JOIN iam_product;
INSERT INTO iam_account_tenant(account_id,tenant_id,iam_role,status,removed_at,join_invitation_id)
SELECT account_id,tenant_id,
       CASE WHEN account_type='TENANT_ADMIN' THEN 'TENANT_ADMIN' ELSE 'MEMBER' END,
       CASE WHEN display_name='Former' THEN 'REMOVED' ELSE 'ACTIVE' END,
       CASE WHEN display_name='Former' THEN now() END,
       CASE WHEN display_name='Employee' THEN (SELECT invitation_id FROM iam_tenant_invitation WHERE accepted_account_id=account_id) END
FROM iam_account CROSS JOIN iam_tenant WHERE account_type<>'PLATFORM';
INSERT INTO iam_recent_tenant(account_id,tenant_id,product_id)
SELECT account_id,tenant_id,p.id FROM iam_account_tenant CROSS JOIN iam_product p WHERE iam_role='MEMBER';
INSERT INTO iam_sso_session(session_hash,account_id,account_token_version,idle_expires_at,absolute_expires_at)
SELECT repeat('c',64),account_id,1,now()+interval '1 hour',now()+interval '2 hours'
FROM iam_account WHERE display_name='Employee';
INSERT INTO iam_refresh_session(session_id,account_id,tenant_id,client_id,client_type,audience,
    account_token_version,tenant_version,membership_version,entitlement_version,created_at,idle_expires_at,absolute_expires_at)
SELECT gen_random_uuid(),a.account_id,m.tenant_id,c.client_id,
       CASE WHEN account_type='PERSONAL' THEN 'WECHAT_MINI' ELSE 'WEB' END,
       CASE WHEN account_type='PERSONAL' THEN 'FORM' ELSE 'IAM_ADMIN' END,
       1,CASE WHEN m.id IS NOT NULL THEN 1 END,m.membership_version,CASE WHEN account_type='PERSONAL' THEN 1 END,
       now()-interval '2 days',now()+interval '1 hour',now()+interval '2 hours'
FROM iam_account a LEFT JOIN iam_account_tenant m USING(account_id)
JOIN oauth2_registered_client c ON (a.account_type='PERSONAL')=(c.client_id<>'iam-admin-web');
UPDATE iam_refresh_session SET status='REVOKED',revoked_at=now()-interval '1 day',revoke_reason='LOGOUT',
       idle_expires_at=now()-interval '1 hour'
WHERE account_id=(SELECT account_id FROM iam_account WHERE display_name='Former');
INSERT INTO iam_refresh_token(token_hash,session_id,issued_at,expires_at,revoked_at)
SELECT replace(session_id::text,'-','')||replace(session_id::text,'-',''),session_id,created_at,idle_expires_at,revoked_at
FROM iam_refresh_session;
INSERT INTO iam_refresh_session_archive(session_id,account_id,tenant_id,client_id,status,created_at,
                                        idle_expires_at,absolute_expires_at,revoked_at)
SELECT gen_random_uuid(),account_id,tenant_id,client_id,status,created_at,idle_expires_at,absolute_expires_at,revoked_at
FROM iam_refresh_session WHERE status='REVOKED';
INSERT INTO iam_auth_state_outbox(state_key,retry_count)
SELECT 'iam:session:state:'||session_id,12 FROM iam_refresh_session WHERE status='REVOKED';
