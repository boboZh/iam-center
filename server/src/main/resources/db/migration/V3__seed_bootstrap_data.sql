-- BootstrapMigration 已在本事务中通过 SAS 注册客户端，并准备好哈希和加密密钥。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM iam_account WHERE platform_role = 'PLATFORM_SUPER_ADMIN') THEN
        RAISE EXCEPTION 'Platform super administrator already exists';
    END IF;
END $$;

INSERT INTO iam_client_metadata (registered_client_id, client_type, product_id)
SELECT id, 'WEB', NULL FROM oauth2_registered_client WHERE client_id = 'iam-admin-web';

INSERT INTO iam_account (username, display_name, password_hash, account_type, platform_role, must_change_password)
SELECT 'platform_admin', '平台超级管理员', password_hash, 'PLATFORM', 'PLATFORM_SUPER_ADMIN', true
FROM pg_temp.iam_bootstrap;

INSERT INTO iam_jwk_key (kid, status, public_jwk, private_key_ciphertext, kek_ref, activated_at)
SELECT kid, 'ACTIVE', public_jwk, ciphertext, kek_ref, now()
FROM pg_temp.iam_bootstrap;
