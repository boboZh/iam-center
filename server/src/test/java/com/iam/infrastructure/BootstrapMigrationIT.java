package com.iam.infrastructure;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.ParseException;
import java.time.Clock;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;

import com.iam.identity.AccountPasswordEncoder;
import com.iam.support.ContainerIntegrationTest;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.util.Throwables.getStackTrace;

class BootstrapMigrationIT extends ContainerIntegrationTest {
    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private ConfigurableEnvironment environment;

    @Test
    void seedsOnlyDedicatedSuperAdminAndConfidentialManagementClient(@Autowired AccountPasswordEncoder passwords) {
        var account = jdbc.queryForMap("SELECT * FROM iam_account");
        assertThat(account).containsEntry("username", "platform_admin")
                .containsEntry("phone", null).containsEntry("account_type", "PLATFORM")
                .containsEntry("platform_role", "PLATFORM_SUPER_ADMIN")
                .containsEntry("status", "ACTIVE").containsEntry("must_change_password", true);
        var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
        assertThat(passwords.matches(IAM_BOOTSTRAP_ADMIN_PASSWORD,
                (String) account.get("password_hash"))).isTrue();

        var client = new JdbcRegisteredClientRepository(jdbc).findByClientId("iam-admin-web");
        assertThat(client).isNotNull();
        assertThat(encoder.matches(IAM_ADMIN_BFF_CLIENT_SECRET,
                client.getClientSecret())).isTrue();
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getAuthorizationGrantTypes()).containsExactlyInAnyOrder(
                AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(client.getScopes()).containsExactlyInAnyOrder("openid", "platform", "tenant");
        assertThat(client.getRedirectUris()).containsExactly(environment.getRequiredProperty("IAM_ADMIN_BFF_REDIRECT_URI"));
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getTokenSettings().isReuseRefreshTokens()).isFalse();
        assertThat(jdbc.queryForMap("SELECT * FROM iam_client_metadata"))
                .containsEntry("registered_client_id", client.getId()).containsEntry("product_id", null)
                .containsEntry("client_type", "WEB").doesNotContainKey("status");
    }

    @Test
    void upgradingFromV6OnlyDropsClientStatus(@Autowired DataSource source, @Autowired BootstrapMigration bootstrap) {
        String schema = "client_upgrade";
        Flyway.configure().dataSource(source).schemas(schema).callbacks(bootstrap).target("6").load().migrate();
        String metadata = "SELECT * FROM client_upgrade.iam_client_metadata";
        var previous = jdbc.queryForMap(metadata);
        assertThat(previous.remove("status")).isEqualTo("ACTIVE");
        String registration = "SELECT * FROM client_upgrade.oauth2_registered_client WHERE client_id='iam-admin-web'";
        var admin = jdbc.queryForMap(registration);

        var upgrade = Flyway.configure().dataSource(source).schemas(schema).target("7").load();
        assertThat(upgrade.migrate().migrationsExecuted).isOne();
        assertThat(jdbc.queryForMap(metadata)).isEqualTo(previous);
        assertThat(jdbc.queryForMap(registration)).isEqualTo(admin);
        assertThat(upgrade.migrate().migrationsExecuted).isZero();
    }

    @Test
    void upgradesLegacyWechatReferenceAtomically(@Autowired DataSource source, @Autowired BootstrapMigration bootstrap) {
        String schema = "wechat_upgrade";
        Flyway.configure().dataSource(source).schemas(schema).callbacks(bootstrap).target("7").load().migrate();
        jdbc.update("INSERT INTO wechat_upgrade.iam_product(product_code,product_name) VALUES ('POS','收银')");
        // 在独立 schema 复用已引导的登记行，模拟 V7 的小程序引用。
        jdbc.update("""
                UPDATE wechat_upgrade.iam_client_metadata SET client_type='WECHAT_MINI',
                    product_id=(SELECT id FROM wechat_upgrade.iam_product WHERE product_code='POS'),
                    wechat_app_id='wx123',wechat_app_secret_ref='LEGACY_WX'
                """);
        var env = new MockEnvironment().withProperty("IAM_WECHAT_KEK", IAM_WECHAT_KEK);
        var secrets = new WechatSecrets(env);
        var migration = new V8__encrypt_wechat_secrets(env, secrets, java.util.Set.of("LEGACY_WX"));
        var upgrade = Flyway.configure().dataSource(source).schemas(schema).javaMigrations(migration).target("8").load();
        assertThatThrownBy(upgrade::migrate).isInstanceOf(FlywayException.class);
        String sql = "SELECT * FROM wechat_upgrade.iam_client_metadata";
        assertThat(jdbc.queryForMap(sql)).containsEntry("wechat_app_secret_ref", "LEGACY_WX")
                .doesNotContainKey("wechat_app_secret_ciphertext");
        env.setProperty("LEGACY_WX", "mock-legacy-secret");
        assertThat(upgrade.migrate().migrationsExecuted).isOne();
        var row = jdbc.queryForMap(sql);
        assertThat(row).doesNotContainKey("wechat_app_secret_ref");
        assertThat(row.toString()).doesNotContain("mock-legacy-secret");
        var encrypted = new WechatSecrets.Encrypted((String) row.get("wechat_app_secret_ciphertext"),
                (Integer) row.get("wechat_app_secret_key_version"));
        assertThat(secrets.decrypt("iam-admin-web", "wx123", encrypted)).isEqualTo("mock-legacy-secret");
    }

    @Test
    void encryptedSigningKeyMatchesPublishedPublicKey() throws Exception {
        var row = jdbc.queryForMap("SELECT * FROM iam_jwk_key");
        assertThat(row).containsEntry("status", "ACTIVE").containsEntry("kek_ref", "IAM_JWK_KEK");
        RSAKey key = RSAKey.parse(row.get("public_jwk").toString());
        assertThat(key.isPrivate()).isFalse();
        assertThat(key.getKeyID()).isEqualTo(row.get("kid"));
        byte[] encrypted = (byte[]) row.get("private_key_ciphertext");
        byte[] kek = Base64.getUrlDecoder().decode(IAM_JWK_KEK);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, encrypted, 0, 12));
        byte[] challenge = key.getKeyID().getBytes(StandardCharsets.UTF_8);
        cipher.updateAAD(challenge);
        byte[] pkcs8 = cipher.doFinal(encrypted, 12, encrypted.length - 12);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8)));
        signer.update(challenge);
        byte[] signature = signer.sign();
        signer.initVerify(key.toRSAPublicKey());
        signer.update(challenge);
        assertThat(signer.verify(signature)).isTrue();
    }

    enum KeyFault {
        WRONG_KEY("引导签名密钥试签验签失败"),
        DAMAGED_CIPHERTEXT("AEADBadTagException"),
        WRONG_KID("引导公钥标识不匹配");

        final String expectedError;

        KeyFault(String expectedError) {
            this.expectedError = expectedError;
        }
    }

    @ParameterizedTest
    @EnumSource(KeyFault.class)
    void invalidSigningKeyRollsBackBootstrap(KeyFault fault, @Autowired DataSource source,
            @Autowired Clock clock) throws Exception {
        // 使用已完成引导的独立密钥模拟公私钥错配，保留本次迁移生成的 kid。
        RSAKey otherKey = RSAKey.parse(jdbc.queryForObject("SELECT public_jwk::text FROM iam_jwk_key", String.class));
        var verifier = new SigningKeyVerifier() {
            @Override
            void verify(String kid, String publicJwk, byte[] ciphertext, byte[] kek)
                    throws GeneralSecurityException, JOSEException, ParseException {
                switch (fault) {
                    case WRONG_KEY -> publicJwk = new RSAKey.Builder(otherKey).keyID(kid).build().toJSONString();
                    case DAMAGED_CIPHERTEXT -> ciphertext[ciphertext.length - 1] ^= 1;
                    case WRONG_KID -> publicJwk = new RSAKey.Builder(RSAKey.parse(publicJwk))
                            .keyID("different").build().toJSONString();
                }
                super.verify(kid, publicJwk, ciphertext, kek);
            }
        };
        String schema = "invalid_key_" + fault.name().toLowerCase(java.util.Locale.ROOT);
        Flyway.configure().dataSource(source).schemas(schema).target("2").load().migrate();
        var migration = Flyway.configure().target("3").dataSource(source).schemas(schema)
                .callbacks(new BootstrapMigration(environment, clock, verifier)).load();

        assertThatThrownBy(migration::migrate).hasStackTraceContaining(fault.expectedError);
        assertBootstrapNotApplied(migration, schema);
    }

    @ParameterizedTest
    @CsvSource({
            "missing, 管理客户端保存后无法读取",
            "extra, 管理客户端回调白名单持久化前后不一致",
            "null_secret, 管理客户端密钥持久化前后不一致",
            "wrong_secret, 管理客户端密钥持久化前后不一致",
            "wrong_method, 管理客户端认证方式持久化前后不一致",
            "extra_method, 管理客户端认证方式持久化前后不一致",
            "no_pkce, 管理客户端未启用 PKCE"
    })
    void rejectsInvalidClientReadback(String fault, String expectedError,
            @Autowired DataSource source, @Autowired BootstrapMigration bootstrap) {
        String schema = "readback_" + fault;
        Flyway.configure().dataSource(source).schemas(schema).target("2").load().migrate();
        var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
        // 在独立 schema 中模拟插入被忽略或客户端配置被改写。
        String triggerBody = switch (fault) {
            case "missing" -> "RETURN NULL";
            case "extra" -> "NEW.redirect_uris := NEW.redirect_uris || ',https://extra.test/callback'; RETURN NEW";
            case "null_secret" -> "NEW.client_secret := NULL; RETURN NEW";
            case "wrong_secret" -> "NEW.client_secret := '%s'; RETURN NEW".formatted(encoder.encode("wrong-secret"));
            case "wrong_method" -> "NEW.client_authentication_methods := 'client_secret_post'; RETURN NEW";
            case "extra_method" -> "NEW.client_authentication_methods := NEW.client_authentication_methods"
                    + " || ',client_secret_post'; RETURN NEW";
            case "no_pkce" -> """
                    NEW.client_settings := jsonb_set(NEW.client_settings::jsonb,
                        '{settings.client.require-proof-key}', 'false')::text;
                    RETURN NEW
                    """;
            default -> throw new IllegalArgumentException(fault);
        };
        jdbc.execute("""
                CREATE FUNCTION %1$s.change_client() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    %2$s;
                END;
                $$
                """.formatted(schema, triggerBody));
        jdbc.execute("""
                CREATE TRIGGER change_client BEFORE INSERT ON %1$s.oauth2_registered_client
                FOR EACH ROW EXECUTE FUNCTION %1$s.change_client()
                """.formatted(schema));
        var migration = Flyway.configure().target("3").dataSource(source).schemas(schema).callbacks(bootstrap).load();

        assertThatThrownBy(migration::migrate).hasStackTraceContaining(expectedError);
        assertBootstrapNotApplied(migration, schema);
        jdbc.execute("DROP TRIGGER change_client ON " + schema + ".oauth2_registered_client");
        assertThat(migration.migrate().migrationsExecuted).isOne();
        assertBootstrapRowCounts(schema, 1);
        var client = jdbc.queryForObject("SELECT * FROM " + schema + ".oauth2_registered_client WHERE client_id = ?",
                new JdbcRegisteredClientRepository.RegisteredClientRowMapper(), "iam-admin-web");
        assertThat(client).isNotNull();
        assertThat(encoder.matches(IAM_ADMIN_BFF_CLIENT_SECRET,
                client.getClientSecret())).isTrue();
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
    }

    @ParameterizedTest
    @CsvSource({"0, ''", "65536, :1", "99999, :65535"})
    void rejectsInvalidRedirectPortAndAllowsCorrectedRetry(int invalidPort, String validSuffix,
            @Autowired DataSource source, @Autowired Clock clock) {
        assertRedirectRejectedThenAccepted("invalid_port_" + invalidPort,
                "https://admin.iam.test:" + invalidPort + "/callback",
                "https://admin.iam.test" + validSuffix + "/callback", source, clock);
    }

    @ParameterizedTest
    @CsvSource({"path, /回调, /%E5%9B%9E%E8%B0%83", "query, /callback?tag=a=b, /callback?tag=a%3Db"})
    void rejectsRedirectThatCannotBeUsedInAuthorizationResponse(String kind, String invalid, String encoded,
            @Autowired DataSource source, @Autowired Clock clock) {
        assertRedirectRejectedThenAccepted("invalid_" + kind,
                "https://admin.iam.test" + invalid, "https://admin.iam.test" + encoded, source, clock);
    }

    private void assertRedirectRejectedThenAccepted(String schema, String invalid, String corrected,
            DataSource source, Clock clock) {
        Flyway.configure().dataSource(source).schemas(schema).target("2").load().migrate();
        var config = new MockEnvironment();
        config.merge(environment);
        config.setProperty("IAM_ADMIN_BFF_REDIRECT_URI", invalid);
        var migration = Flyway.configure().target("3").dataSource(source).schemas(schema)
                .callbacks(new BootstrapMigration(config, clock, new SigningKeyVerifier())).load();

        assertThatThrownBy(migration::migrate).hasStackTraceContaining("IAM_ADMIN_BFF_REDIRECT_URI");
        assertBootstrapNotApplied(migration, schema);

        config.setProperty("IAM_ADMIN_BFF_REDIRECT_URI", corrected);
        assertThat(migration.migrate().migrationsExecuted).isOne();
        assertThat(jdbc.queryForObject("SELECT redirect_uris FROM " + schema
                + ".oauth2_registered_client WHERE client_id = 'iam-admin-web'", String.class)).isEqualTo(corrected);
    }

    @ParameterizedTest
    @CsvSource({"short, 15, 16", "long, 33, 32"})
    void validatesPasswordLength(String kind, int invalidLength, int validLength,
            @Autowired DataSource source, @Autowired Clock clock) {
        String prefix = "Aa1!";
        assertPasswordRejectedThenAccepted("password_" + kind,
                prefix + "a".repeat(invalidLength - 4), prefix + "a".repeat(validLength - 4), source, clock);
    }

    @ParameterizedTest
    @CsvSource({"missing_symbol, Abcdefgh12345678", "unicode, Abcdefgh1234567!密",
            "emoji, Abcdefgh1234567!😀", "space, 'Abcdefgh1234567! '"})
    void rejectsInvalidPlatformPassword(String kind, String invalid,
            @Autowired DataSource source, @Autowired Clock clock) {
        assertPasswordRejectedThenAccepted("password_" + kind, invalid, IAM_BOOTSTRAP_ADMIN_PASSWORD, source, clock);
    }

    @ParameterizedTest
    @CsvSource({"blank, ' '", "nbsp, '\u00A0'", "figure, '\u2007'", "narrow, '\u202F'",
            "mixed, ' \u00A0\u2007\u202F'", "nel, '\u0085'", "nel_space, '\u0085 '"})
    void rejectsWhitespaceOnlyPassword(String kind, String pattern,
            @Autowired DataSource source, @Autowired Clock clock) {
        String blank = pattern.repeat(16 / pattern.length());
        String corrected = IAM_BOOTSTRAP_ADMIN_PASSWORD;
        assertPasswordRejectedThenAccepted("password_" + kind, blank, corrected, source, clock);
    }

    @Test
    void rejectsUnpairedSurrogatesBeforeHashing(@Autowired DataSource source, @Autowired Clock clock) {
        String prefix = "Aa1!" + "A".repeat(11);
        assertPasswordRejectedThenAccepted("password_high", prefix + '\uD800', prefix + "a", source, clock);
        assertPasswordRejectedThenAccepted("password_low", prefix + '\uDC00', prefix + "a", source, clock);
    }

    @Test
    void preservesLiteralPasswordAndRedactsInvalidPassword(@Autowired DataSource source, @Autowired Clock clock) {
        String literal = "Test$Dollar$1234";
        assertPasswordRejectedThenAccepted("literal_password", "bad${NO_KEY}", literal, source, clock);
    }

    @ParameterizedTest
    @ValueSource(strings = {"IAM_ADMIN_BFF_CLIENT_SECRET", "IAM_JWK_KEK"})
    void rejectsPlaceholderInsteadOfExpandingKey(String name, @Autowired DataSource source, @Autowired Clock clock) {
        String schema = "literal_" + name.toLowerCase(java.util.Locale.ROOT);
        Flyway.configure().dataSource(source).schemas(schema).target("2").load().migrate();
        var config = new MockEnvironment();
        config.merge(environment);
        config.setProperty("OTHER_KEY", "A".repeat(43));
        config.setProperty(name, "${OTHER_KEY}");
        var migration = Flyway.configure().target("3").dataSource(source).schemas(schema)
                .callbacks(new BootstrapMigration(config, clock, new SigningKeyVerifier())).load();

        assertThatThrownBy(migration::migrate)
                .hasStackTraceContaining(name + " 必须是 32 字节")
                .satisfies(error -> assertThat(getStackTrace(error)).doesNotContain("${OTHER_KEY}"));
        assertBootstrapNotApplied(migration, schema);
    }

    private void assertPasswordRejectedThenAccepted(String schema, String invalid, String corrected,
            DataSource source, Clock clock) {
        String expectedError = "IAM_BOOTSTRAP_ADMIN_PASSWORD PLATFORM 密码须为 16～32 位";
        Flyway.configure().dataSource(source).schemas(schema).target("2").load().migrate();
        var config = new MockEnvironment();
        config.merge(environment);
        config.setProperty("IAM_BOOTSTRAP_ADMIN_PASSWORD", invalid);
        var migration = Flyway.configure().target("3").dataSource(source).schemas(schema)
                .callbacks(new BootstrapMigration(config, clock, new SigningKeyVerifier())).load();

        assertThatThrownBy(migration::migrate).hasStackTraceContaining(expectedError)
                .satisfies(error -> assertThat(getStackTrace(error)).doesNotContain(invalid));
        assertBootstrapNotApplied(migration, schema);

        config.setProperty("IAM_BOOTSTRAP_ADMIN_PASSWORD", corrected);
        assertThat(migration.migrate().migrationsExecuted).isOne();
        String hash = jdbc.queryForObject("SELECT password_hash FROM " + schema + ".iam_account", String.class);
        assertThat(PasswordEncoderFactories.createDelegatingPasswordEncoder().matches(corrected, hash)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"iam_client_metadata", "iam_account", "iam_jwk_key"})
    void rollsBackWhenSeedInsertIsSkipped(String table, @Autowired DataSource source,
            @Autowired BootstrapMigration bootstrap) {
        String schema = "skip_" + table;
        Flyway.configure().dataSource(source).schemas(schema).target("2").load().migrate();
        jdbc.execute("""
                CREATE FUNCTION %1$s.skip_insert() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RETURN NULL;
                END;
                $$
                """.formatted(schema));
        jdbc.execute("""
                CREATE TRIGGER skip_insert BEFORE INSERT ON %1$s.%2$s
                FOR EACH ROW EXECUTE FUNCTION %1$s.skip_insert()
                """.formatted(schema, table));
        var migration = Flyway.configure().target("3").dataSource(source).schemas(schema).callbacks(bootstrap).load();

        assertThatThrownBy(migration::migrate).hasStackTraceContaining("V3 引导校验失败，" + table);
        assertBootstrapNotApplied(migration, schema);

        jdbc.execute("DROP TRIGGER skip_insert ON " + schema + "." + table);
        assertThat(migration.migrate().migrationsExecuted).isOne();
        assertBootstrapRowCounts(schema, 1);
    }

    private void assertBootstrapNotApplied(Flyway migration, String schema) {
        assertThat(migration.info().current().getVersion().getVersion()).isEqualTo("2");
        assertBootstrapRowCounts(schema, 0);
    }

    private void assertBootstrapRowCounts(String schema, int expected) {
        for (String table : new String[]{"oauth2_registered_client", "iam_client_metadata", "iam_account", "iam_jwk_key"}) {
            assertThat(jdbc.queryForObject("SELECT count(*) FROM " + schema + "." + table, Integer.class))
                    .as(table).isEqualTo(expected);
        }
    }

    @Test
    void upgradeRollsBackOnConflictAndNeverResetsCredentials(@Autowired DataSource source,
            @Autowired BootstrapMigration bootstrap, @Autowired Clock clock) {
        Flyway.configure().dataSource(source).schemas("upgrade").target("2").load().migrate();
        var withoutCredentials = Flyway.configure().target("3").dataSource(source).schemas("upgrade")
                .callbacks(new BootstrapMigration(new MockEnvironment(), clock, new SigningKeyVerifier())).load();
        assertThatThrownBy(withoutCredentials::migrate).hasStackTraceContaining("IAM_BOOTSTRAP_ADMIN_PASSWORD");

        jdbc.update("""
                INSERT INTO upgrade.iam_account (username, display_name, password_hash, account_type, platform_role)
                VALUES ('existing', 'Existing', 'old', 'PLATFORM', 'PLATFORM_SUPER_ADMIN')
                """);
        var migration = Flyway.configure().target("3").dataSource(source).schemas("upgrade").callbacks(bootstrap).load();
        assertThatThrownBy(migration::migrate).isInstanceOf(FlywayException.class)
                .hasStackTraceContaining("Platform super administrator already exists");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM upgrade.oauth2_registered_client", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT password_hash FROM upgrade.iam_account", String.class)).isEqualTo("old");

        jdbc.update("DELETE FROM upgrade.iam_account WHERE username = 'existing'");
        assertThat(migration.migrate().migrationsExecuted).isOne();
        jdbc.update("UPDATE upgrade.iam_account SET password_hash = 'changed', must_change_password = false");
        jdbc.update("UPDATE upgrade.oauth2_registered_client SET client_secret = 'rotated'");
        assertThat(withoutCredentials.migrate().migrationsExecuted).isZero();
        assertThat(jdbc.queryForMap("SELECT * FROM upgrade.iam_account"))
                .containsEntry("password_hash", "changed").containsEntry("must_change_password", false);
        assertThat(jdbc.queryForObject("SELECT client_secret FROM upgrade.oauth2_registered_client", String.class))
                .isEqualTo("rotated");
    }
}
