package com.iam.infrastructure;

import java.util.Set;

import com.iam.common.CredentialProperties;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.stereotype.Component;

@Component
public final class V8__encrypt_wechat_secrets extends BaseJavaMigration {
    private final ConfigurableEnvironment environment;
    private final WechatSecrets secrets;
    private final Set<String> legacyRefs;

    public V8__encrypt_wechat_secrets(ConfigurableEnvironment environment, WechatSecrets secrets,
            @Value("${iam.wechat.secret-refs:WECHAT_REPORT_APP_SECRET}") Set<String> legacyRefs) {
        this.environment = environment;
        this.secrets = secrets;
        this.legacyRefs = legacyRefs;
    }

    @Override
    public void migrate(Context context) {
        var jdbc = new JdbcTemplate(new SingleConnectionDataSource(context.getConnection(), true));
        jdbc.execute("""
                ALTER TABLE iam_client_metadata ADD COLUMN wechat_app_secret_ciphertext text,
                    ADD COLUMN wechat_app_secret_key_version integer
                """);
        // 仅迁移期间读取旧白名单。任何一条无法迁移都回滚整个事务。
        jdbc.query("""
                SELECT c.client_id,m.registered_client_id,m.wechat_app_id,m.wechat_app_secret_ref
                FROM iam_client_metadata m JOIN oauth2_registered_client c ON c.id=m.registered_client_id
                WHERE m.client_type='WECHAT_MINI'
                """, row -> {
            String ref = row.getString("wechat_app_secret_ref");
            if (!legacyRefs.contains(ref)) throw new IllegalStateException("旧微信密钥引用未获允许");
            String secret = CredentialProperties.find(environment, ref).filter(s -> !s.isBlank())
                    .orElseThrow(() -> new IllegalStateException("缺少旧微信密钥"));
            var value = secrets.encrypt(row.getString("client_id"), row.getString("wechat_app_id"), secret);
            jdbc.update("""
                    UPDATE iam_client_metadata SET wechat_app_secret_ciphertext=?,wechat_app_secret_key_version=?
                    WHERE registered_client_id=?
                    """, value.ciphertext(), value.version(), row.getString("registered_client_id"));
        });
        jdbc.execute("""
                ALTER TABLE iam_client_metadata DROP COLUMN wechat_app_secret_ref,
                    ADD CONSTRAINT wechat_credentials CHECK (
                        CASE WHEN client_type='WEB' THEN wechat_app_id IS NULL AND wechat_app_secret_ciphertext IS NULL
                            AND wechat_app_secret_key_version IS NULL
                        ELSE product_id IS NOT NULL AND (wechat_app_id ~ '[^[:space:]]') IS TRUE
                            AND (length(wechat_app_secret_ciphertext) >= 40 AND wechat_app_secret_key_version > 0) IS TRUE END)
                """);
    }
}
