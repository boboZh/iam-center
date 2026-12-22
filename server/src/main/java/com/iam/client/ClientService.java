package com.iam.client;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateTransactions;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

@Service
public class ClientService {
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    @JsonInclude(JsonInclude.Include.ALWAYS)
    public record Client(String clientId, String clientName, String clientType, UUID productId, String status,
                         List<String> redirectUris, String wechatAppId, String wechatAppSecretRef) {}

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Registration(Client client, @JsonInclude(JsonInclude.Include.NON_NULL) String clientSecret) {
        @Override
        public String toString() {
            return "Registration[clientId=" + client.clientId() + "]";
        }
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final AccountAccessService access;
    private final SecurityAudit audit;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    private final JdbcRegisteredClientRepository repository;
    private final JdbcRegisteredClientRepository.RegisteredClientParametersMapper parameters =
            new JdbcRegisteredClientRepository.RegisteredClientParametersMapper();

    public ClientService(JdbcTemplate jdbc, TransactionTemplate transaction, AccountAccessService access,
                         SecurityAudit audit, Clock clock) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.access = access;
        this.audit = audit;
        this.clock = clock;
        this.repository = new JdbcRegisteredClientRepository(jdbc);
    }

    public Registration register(UUID actor, JsonNode body) {
        AuthStateTransactions.requireOutsideTransaction();
        String id = UUID.randomUUID().toString();
        return audit.execute(actor, null, "CLIENT_REGISTER", id, () -> {
            if (body == null || !body.isObject() || body.has("client_id") || body.has("client_secret")) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            String name = ClientConfiguration.text(body, "client_name");
            String type = ClientConfiguration.text(body, "client_type");
            String rawId = ClientConfiguration.text(body, "product_id");
            // SAS 会把没有可见文本的名称替换成内部主键。
            if (!StringUtils.hasText(name) || name.codePointCount(0, name.length()) > 200
                    || !rawId.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            UUID product = UUID.fromString(rawId);
            ClientConfiguration config = ClientConfiguration.parse(body, type, 3);
            String secret = type.equals("WEB") ? newSecret() : null;
            String hash = secret == null ? null : encoder.encode(secret);
            for (int attempt = 0; attempt < 3; attempt++) {
                String publicId = ClientIds.newBusinessClientId();
                var client = new Client(publicId, name, type, product, "ACTIVE", config.redirects(),
                        config.appId(), config.secretRef());
                var registered = build(id, client, hash);
                Boolean inserted = transaction.execute(tx -> {
                    access.lockPlatformAdmin(actor);
                    String code = jdbc.queryForList("SELECT product_code FROM iam_product WHERE id=? FOR SHARE",
                            String.class, product).stream().findFirst()
                            .orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
                    if (type.equals("WECHAT_MINI") && !code.equals("FORM")) {
                        throw new BusinessException(ErrorCode.INVALID_REQUEST);
                    }
                    if (!insert(registered)) {
                        tx.setRollbackOnly();
                        return false;
                    }
                    jdbc.update("""
                            INSERT INTO iam_client_metadata(registered_client_id, product_id, client_type,
                                wechat_app_id, wechat_app_secret_ref) VALUES (?, ?, ?, ?, ?)
                            """, id, product, type, config.appId(), config.secretRef());
                    config.verify(repository, id);
                    return true;
                });
                if (Boolean.TRUE.equals(inserted)) {
                    return new Registration(client, secret);
                }
            }
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        });
    }

    public enum Status { ACTIVE, DISABLED }
    public record Page(List<Client> items, long page, int size, long total) {}

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Rotation(String clientSecret) {
        @Override
        public String toString() {
            return "Rotation[REDACTED]";
        }
    }

    public Page list(UUID actor, long page, int size, String keyword) {
        AuthStateTransactions.requireOutsideTransaction();
        return audit.execute(actor, null, "CLIENT_LIST", "iam_client_metadata", () -> transaction.execute(tx -> {
            access.lockPlatformAdmin(actor);
            if (page < 1 || page > 9007199254740991L || size < 1 || size > 100
                    || keyword != null && (keyword.isEmpty() || keyword.indexOf(0) >= 0)) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            String term = keyword == null ? "" : keyword;
            // 同一条查询共享快照。即使请求的页为空，左连接也会保留总数。
            return jdbc.query("""
                    WITH matching AS NOT MATERIALIZED (
                        SELECT c.client_id, c.client_name, m.client_type, m.product_id, m.status,
                               c.redirect_uris, m.wechat_app_id, m.wechat_app_secret_ref
                        FROM oauth2_registered_client c JOIN iam_client_metadata m ON m.registered_client_id=c.id
                        WHERE strpos(lower(c.client_id),lower(?))>0 OR strpos(lower(c.client_name),lower(?))>0
                    )
                    SELECT counts.total, entries.*
                    FROM (SELECT count(*) AS total FROM matching) counts
                    LEFT JOIN (SELECT * FROM matching ORDER BY client_id LIMIT ? OFFSET ?) entries ON true
                    ORDER BY entries.client_id
                    """, row -> {
                row.next();
                long total = row.getLong("total");
                var items = new ArrayList<Client>();
                do {
                    if (row.getString("client_id") != null) {
                        String redirects = row.getString("redirect_uris");
                        items.add(new Client(row.getString("client_id"), row.getString("client_name"),
                                row.getString("client_type"), row.getObject("product_id", UUID.class), row.getString("status"),
                                redirects == null || redirects.isEmpty() ? List.of() : List.of(redirects.split(",")),
                                row.getString("wechat_app_id"), row.getString("wechat_app_secret_ref")));
                    }
                } while (row.next());
                return new Page(items, page, size, total);
            }, term, term, size, (page - 1) * size);
        }));
    }

    public void setStatus(UUID actor, String clientId, Status status) {
        change(actor, clientId, "CLIENT_STATUS", client -> {
            if (status == null) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            jdbc.update("UPDATE iam_client_metadata SET status=? WHERE registered_client_id=?",
                    status.name(), client.id());
            return null;
        });
    }

    public void configure(UUID actor, String clientId, JsonNode body) {
        change(actor, clientId, "CLIENT_CONFIGURE", client -> {
            if (body == null || !body.isObject()) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            var config = ClientConfiguration.parse(body, client.type(), 0);
            if (ClientIds.ADMIN_WEB.equals(clientId)) {
                config.validateAdminRedirects();
            }
            if ("WEB".equals(client.type())) {
                jdbc.update("UPDATE oauth2_registered_client SET redirect_uris=? WHERE id=?",
                        String.join(",", config.redirects()), client.id());
                config.verify(repository, client.id());
            } else {
                jdbc.update("""
                        UPDATE iam_client_metadata SET wechat_app_id=?, wechat_app_secret_ref=?
                        WHERE registered_client_id=?
                        """, config.appId(), config.secretRef(), client.id());
            }
            return null;
        });
    }

    public Rotation rotateSecret(UUID actor, String clientId) {
        return change(actor, clientId, "CLIENT_ROTATE_SECRET", client -> {
            if (!"WEB".equals(client.type())) {
                throw new BusinessException(ErrorCode.INVALID_REQUEST);
            }
            String secret = newSecret();
            jdbc.update("UPDATE oauth2_registered_client SET client_secret=?, client_secret_expires_at=NULL WHERE id=?",
                    encoder.encode(secret), client.id());
            return new Rotation(secret);
        });
    }

    private record LockedClient(String id, String type) {}

    private <T> T change(UUID actor, String clientId, String action, Function<LockedClient, T> operation) {
        AuthStateTransactions.requireOutsideTransaction();
        boolean valid = ClientIds.ADMIN_WEB.equals(clientId) || clientId != null
                && clientId.matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}");
        return audit.execute(actor, null, action, valid ? clientId : "iam_client_metadata", () ->
                transaction.execute(tx -> {
                    access.lockPlatformAdmin(actor);
                    if (!valid) {
                        throw new BusinessException(ErrorCode.INVALID_REQUEST);
                    }
                    var client = jdbc.query("""
                            SELECT c.id, m.client_type FROM oauth2_registered_client c
                            JOIN iam_client_metadata m ON m.registered_client_id=c.id
                            WHERE c.client_id=? FOR UPDATE OF c,m
                            """, (row, index) -> new LockedClient(row.getString(1), row.getString(2)), clientId)
                            .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
                    return operation.apply(client);
                }));
    }

    private String newSecret() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private RegisteredClient build(String id, Client client, String hash) {
        var builder = RegisteredClient.withId(id).clientId(client.clientId()).clientName(client.clientName())
                .clientIdIssuedAt(clock.instant());
        if ("WEB".equals(client.clientType())) {
            builder.clientSecret(hash).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                    .scope("openid").redirectUris(values -> values.addAll(client.redirectUris()))
                    .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                    .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(30))
                            .refreshTokenTimeToLive(Duration.ofDays(7)).reuseRefreshTokens(false).build());
        } else {
            // SAS 要求至少一个 grant。小程序仅走独立微信入口，不开放标准授权码或刷新 grant。
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(new AuthorizationGrantType("urn:iam:wechat-mini"));
        }
        return builder.build();
    }

    // SAS save 会先查重，还可能按内部主键更新。此处只允许 INSERT，并精确识别公开标识冲突。
    private boolean insert(RegisteredClient client) {
        return jdbc.update("""
                INSERT INTO oauth2_registered_client(id, client_id, client_id_issued_at, client_secret,
                    client_secret_expires_at, client_name, client_authentication_methods, authorization_grant_types,
                    redirect_uris, post_logout_redirect_uris, scopes, client_settings, token_settings)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (client_id) DO NOTHING
                """, parameters.apply(client).toArray()) == 1;
    }
}
