package com.iam.infrastructure;

import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.iam.client.ClientIds;
import com.iam.common.CredentialProperties;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.flywaydb.core.api.callback.Callback;
import org.flywaydb.core.api.callback.Context;
import org.flywaydb.core.api.callback.Event;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

/** 仅在 Flyway 实际执行 V3 时读取引导凭证，使用迁移本身的连接和事务。 */
@Component
final class BootstrapMigration implements Callback {
    private static final String KEK_REF = "IAM_JWK_KEK";
    private final ConfigurableEnvironment environment;
    private final Clock clock;
    private final SigningKeyVerifier verifier;

    BootstrapMigration(ConfigurableEnvironment environment, Clock clock, SigningKeyVerifier verifier) {
        this.environment = environment;
        this.clock = clock;
        this.verifier = verifier;
    }

    @Override
    public boolean supports(Event event, Context context) {
        return (event == Event.BEFORE_EACH_MIGRATE || event == Event.AFTER_EACH_MIGRATE)
                && "V3__seed_bootstrap_data.sql".equals(context.getMigrationInfo().getScript());
    }

    @Override
    public boolean canHandleInTransaction(Event event, Context context) {
        return true;
    }

    @Override
    public String getCallbackName() {
        return "iam-bootstrap";
    }

    @Override
    public void handle(Event event, Context context) {
        var jdbc = new JdbcTemplate(new SingleConnectionDataSource(context.getConnection(), true));
        if (event == Event.AFTER_EACH_MIGRATE) {
            verifySeed(jdbc);
            return;
        }

        String password = CredentialProperties.require(environment, "IAM_BOOTSTRAP_ADMIN_PASSWORD");
        // 拒绝孤立代理项，避免 UTF-8 编码和 bcrypt 将其静默替换为问号。
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(password)) {
            throw new IllegalStateException("IAM_BOOTSTRAP_ADMIN_PASSWORD 必须是有效的 Unicode 字符串");
        }
        int codePointCount = password.codePointCount(0, password.length());
        int byteLength = password.getBytes(StandardCharsets.UTF_8).length;
        // isWhitespace 不包含不换行空格，需同时检查 Unicode 空格分隔符。
        boolean allWhitespace = password.codePoints()
                .allMatch(cp -> Character.isWhitespace(cp) || Character.isSpaceChar(cp)|| cp == 0x0085);
        if (allWhitespace || codePointCount < 16 || byteLength > 72) {
            throw new IllegalStateException("IAM_BOOTSTRAP_ADMIN_PASSWORD 至少 16 个字符，最多 72 字节，且不能全为空白");
        }
        String secret = randomValue("IAM_ADMIN_BFF_CLIENT_SECRET");
        String kek = randomValue(KEK_REF);
        if (password.equals(secret) || password.equals(kek) || secret.equals(kek)) {
            throw new IllegalStateException("引导凭证须分别生成");
        }
        var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
        var client = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(ClientIds.ADMIN_WEB)
                .clientIdIssuedAt(clock.instant())
                .clientSecret(encoder.encode(secret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri(redirectUri())
                .scope("openid").scope("platform").scope("tenant")
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(30))
                        .refreshTokenTimeToLive(Duration.ofDays(7))
                        .reuseRefreshTokens(false).build())
                .build();
        var repository = new JdbcRegisteredClientRepository(jdbc);
        repository.save(client);
        RegisteredClient savedClient = repository.findById(client.getId());
        if (savedClient == null) {
            throw new IllegalStateException("管理客户端保存后无法读取");
        }
        String expectedHash = client.getClientSecret();
        if (expectedHash == null || !expectedHash.equals(savedClient.getClientSecret())) {
            throw new IllegalStateException("管理客户端密钥持久化前后不一致");
        }
        if (!client.getClientAuthenticationMethods().equals(savedClient.getClientAuthenticationMethods())) {
            throw new IllegalStateException("管理客户端认证方式持久化前后不一致");
        }
        if (!savedClient.getClientSettings().isRequireProofKey()) {
            throw new IllegalStateException("管理客户端未启用 PKCE");
        }
        if (!client.getRedirectUris().equals(savedClient.getRedirectUris())) {
            throw new IllegalStateException("管理客户端回调白名单持久化前后不一致");
        }

        try {
            prepareSeed(jdbc, client.getId(), encoder.encode(password), Base64.getUrlDecoder().decode(kek));
        } catch (GeneralSecurityException | JOSEException | ParseException ex) {
            throw new IllegalStateException("无法生成、加密或验证引导签名密钥", ex);
        }
    }

    // 保持 V3 脚本校验和不变，在提交前按本次引导的标识和凭证核对实际落库结果。
    private void verifySeed(JdbcTemplate jdbc) {
        requireOne(jdbc, "iam_client_metadata", """
                SELECT count(*) FROM pg_temp.iam_bootstrap b
                JOIN oauth2_registered_client c ON c.id = b.registered_client_id
                JOIN iam_client_metadata m ON m.registered_client_id = c.id
                WHERE c.client_id = ? AND m.client_type = 'WEB'
                  AND m.product_id IS NULL AND m.status = 'ACTIVE'
                """, ClientIds.ADMIN_WEB);
        requireOne(jdbc, "iam_account", """
                SELECT count(*) FROM iam_account a
                JOIN pg_temp.iam_bootstrap b ON a.password_hash = b.password_hash
                WHERE a.username = 'platform_admin' AND a.account_type = 'PLATFORM'
                  AND a.platform_role = 'PLATFORM_SUPER_ADMIN'
                  AND a.status = 'ACTIVE' AND a.must_change_password
                """);
        requireOne(jdbc, "iam_jwk_key", """
                SELECT count(*) FROM iam_jwk_key k
                JOIN pg_temp.iam_bootstrap b ON k.kid = b.kid
                WHERE k.status = 'ACTIVE' AND k.public_jwk = b.public_jwk
                  AND k.private_key_ciphertext = b.ciphertext AND k.kek_ref = b.kek_ref
                """);
    }

    private void requireOne(JdbcTemplate jdbc, String table, String sql, Object... args) {
        long count = jdbc.queryForObject(sql, Long.class, args);
        if (count != 1) {
            throw new IllegalStateException("V3 引导校验失败，" + table + " 预期匹配 1 行，实际匹配 " + count + " 行");
        }
    }

    private String randomValue(String name) {
        String value = CredentialProperties.require(environment, name);
        if (!value.matches("[A-Za-z0-9_-]{43}") || !Base64.getUrlEncoder().withoutPadding()
                .encodeToString(Base64.getUrlDecoder().decode(value)).equals(value)) {
            throw new IllegalStateException(name + " 必须是 32 字节的无填充 Base64URL 编码");
        }
        return value;
    }

    private String redirectUri() {
        String value = environment.getRequiredProperty("IAM_ADMIN_BFF_REDIRECT_URI");
        URI uri;
        try {
            uri = URI.create(value);
            // SAS 构造授权响应时按已编码 URI 处理。这里只校验，保留精确白名单原值。
            UriComponentsBuilder.fromUriString(value).build(true);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("IAM_ADMIN_BFF_REDIRECT_URI 格式无效，请检查路径和查询参数的百分号编码");
        }
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new IllegalStateException("IAM_ADMIN_BFF_REDIRECT_URI 的显式端口必须在 1～65535 之间");
        }
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getFragment() != null || value.contains(",") || value.length() > 1000) {
            throw new IllegalStateException("IAM_ADMIN_BFF_REDIRECT_URI 必须是单个有效的 HTTPS 回调地址");
        }
        return value;
    }

    private void prepareSeed(JdbcTemplate jdbc, String registeredClientId, String passwordHash, byte[] kek)
            throws GeneralSecurityException, JOSEException, ParseException {
        String kid = UUID.randomUUID().toString();
        var key = new RSAKeyGenerator(3072).keyID(kid).keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256).generate();
        byte[] nonce = new byte[SigningKeyVerifier.NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kek, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(kid.getBytes(StandardCharsets.UTF_8));
        byte[] encrypted = cipher.doFinal(key.toPrivateKey().getEncoded());

        byte[] ciphertext = ByteBuffer.allocate(nonce.length + encrypted.length)
                .put(nonce).put(encrypted).array();
        String publicJwk = key.toPublicJWK().toJSONString();
        verifier.verify(kid, publicJwk, ciphertext, kek);

        // 参数绑定避免将凭证写入 Flyway 脚本文本，临时表随迁移事务结束自动清除。
        jdbc.update("""
                CREATE TEMP TABLE iam_bootstrap ON COMMIT DROP AS
                SELECT ?::text AS password_hash, ?::text AS kid, ?::jsonb AS public_jwk,
                       ?::bytea AS ciphertext, ?::text AS kek_ref, ?::text AS registered_client_id
                """, passwordHash, kid, publicJwk, ciphertext, KEK_REF, registeredClientId);
    }
}
