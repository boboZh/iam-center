package com.iam.client;

import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iam.audit.SecurityAudit;
import com.iam.identity.AccountAccessService;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementSetter;
import org.springframework.jdbc.core.ResultSetExtractor;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.spy;

@ExtendWith(OutputCaptureExtension.class)
class ClientServiceIT extends ContainerIntegrationTest {
    @Autowired ClientService clients;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper mapper;
    UUID actor;
    ObjectNode web;
    ObjectNode mini;
    JdbcRegisteredClientRepository repository;

    @BeforeEach
    void setup() {
        repository = new JdbcRegisteredClientRepository(jdbc);
        actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        UUID product = jdbc.queryForObject("""
                INSERT INTO iam_product(product_code,product_name) VALUES ('FORM','填报')
                ON CONFLICT (product_code) DO UPDATE SET product_name='填报' RETURNING id
                """, UUID.class);
        web = mapper.createObjectNode().put("client_name", "填报").put("product_id", product.toString())
                .put("client_type", "WEB");
        mini = web.deepCopy().put("client_type", "WECHAT_MINI").put("wechat_app_id", "wx123")
                .put("wechat_app_secret_ref", "WECHAT_REPORT_APP_SECRET");
        web.putArray("redirect_uris").add("https://example.org/a%2Cb").add("https://example.org/b");
    }

    @Test
    void registrationAndSecretIsolation(CapturedOutput logs) {
        var created = clients.register(actor, web);
        var client = repository.findByClientId(created.client().clientId());
        assertThat(client.getId()).isNotEqualTo(client.getClientId());
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getRedirectUris()).containsExactlyInAnyOrderElementsOf(created.client().redirectUris());
        assertThat(created.clientSecret()).matches("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]");
        assertThat(PasswordEncoderFactories.createDelegatingPasswordEncoder()
                .matches(created.clientSecret(), client.getClientSecret())).isTrue();
        assertThat(mapper.valueToTree(created).path("client_secret").asText()).isEqualTo(created.clientSecret());
        var wx = clients.register(actor, mini);
        assertThat(mapper.valueToTree(wx).has("client_secret")).isFalse();
        assertThat(mapper.valueToTree(wx).at("/client/client_id").asText()).matches("cli_[a-f0-9]{32}");
        assertThat(repository.findByClientId(wx.client().clientId()).getClientSecret()).isNull();
        assertThat(logs.getAll() + created + jdbc.queryForList("SELECT * FROM iam_audit_log"))
                .doesNotContain(created.clientSecret(), "WECHAT_REPORT_APP_SECRET");
    }

    @Test
    void rejectsCallerCredentialsAndInvalidCallbacksBeforeWriting() {
        int before = count();
        for (var body : new ObjectNode[]{web, mini}) {
            for (String field : new String[]{"client_id", "client_secret"}) {
                assertThatThrownBy(() -> clients.register(actor, body.deepCopy().put(field, "iam-admin-web")))
                        .hasMessage("INVALID_REQUEST");
                assertThatThrownBy(() -> clients.register(actor, body.deepCopy().putNull(field)))
                        .hasMessage("INVALID_REQUEST");
            }
        }
        for (String uri : new String[]{"https://x/a,b", "https://x/#part", "relative", "https://x/a",
                "https://x/" + "x".repeat(980)}) {
            web.putArray("redirect_uris").add("https://x/a").add(uri);
            assertThatThrownBy(() -> clients.register(actor, web)).hasMessage("INVALID_REDIRECT_URI");
        }
        assertThatThrownBy(() -> clients.register(UUID.randomUUID(), mini)).hasMessage("FORBIDDEN_ADMIN_SCOPE");
        assertThatThrownBy(() -> clients.register(actor, mini.deepCopy().put("product_id", UUID.randomUUID().toString())))
                .hasMessage("NOT_FOUND");
        assertThat(count()).isEqualTo(before);
    }

    @Test
    void concurrentIdentifiersAndForcedCollision() {
        var first = CompletableFuture.supplyAsync(() -> clients.register(actor, mini));
        var second = clients.register(actor, mini);
        String original = first.join().client().clientId();
        assertThat(second.client().clientId()).isNotEqualTo(original);
        String oldId = repository.findByClientId(original).getId();
        String next = ClientIds.newBusinessClientId();
        int before = count();
        try (var ids = mockStatic(ClientIds.class)) {
            ids.when(ClientIds::newBusinessClientId).thenReturn(original, next);
            assertThat(clients.register(actor, mini).client().clientId()).isEqualTo(next);
        }
        assertThat(repository.findByClientId(original).getId()).isEqualTo(oldId);
        assertThat(count()).isEqualTo(before + 1);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM oauth2_registered_client c
                LEFT JOIN iam_client_metadata m ON m.registered_client_id=c.id WHERE m.registered_client_id IS NULL
                """, Integer.class)).isZero();
    }

    @Test
    void metadataFailureRollsBackSas() {
        int before = count();
        jdbc.execute("ALTER TABLE iam_client_metadata ADD CONSTRAINT reject_test CHECK (wechat_app_id <> 'reject')");
        try {
            assertThatThrownBy(() -> clients.register(actor, mini.put("wechat_app_id", "reject")))
                    .isInstanceOf(DataIntegrityViolationException.class);
            assertThat(count()).isEqualTo(before);
        } finally {
            jdbc.execute("ALTER TABLE iam_client_metadata DROP CONSTRAINT reject_test");
        }
    }

    @Test
    void manageWebByPublicIdAndRotateOnce(CapturedOutput logs) throws Exception {
        var created = clients.register(actor, web);
        String id = created.client().clientId();
        var original = repository.findByClientId(id);
        clients.setStatus(actor, id, ClientService.Status.DISABLED);
        assertThat(clients.list(actor, 1, 1, id).items().getFirst().status()).isEqualTo("DISABLED");
        var config = mapper.createObjectNode();
        String uri = "https://x/" + "a".repeat(990);
        config.putArray("redirect_uris").add(uri);
        clients.configure(actor, id, config);
        config.withArray("redirect_uris").add("https://y/");
        assertThatThrownBy(() -> clients.configure(actor, id, config)).hasMessage("INVALID_REDIRECT_URI");
        var rotation = clients.rotateSecret(actor, id);
        clients.setStatus(actor, id, ClientService.Status.ACTIVE);
        var saved = repository.findByClientId(id);
        assertThat(saved.getId()).isEqualTo(original.getId());
        assertThat(saved.getRedirectUris()).containsExactly(uri);
        var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
        assertThat(encoder.matches(rotation.clientSecret(), saved.getClientSecret())).isTrue();
        assertThat(encoder.matches(created.clientSecret(), saved.getClientSecret())).isFalse();
        assertThat(mapper.valueToTree(rotation).path("client_secret").asText()).isEqualTo(rotation.clientSecret());
        var page = clients.list(actor, 1, 10, id);
        assertThat(page.total()).isOne();
        var item = page.items().getFirst();
        assertThat(item.status()).isEqualTo("ACTIVE");
        assertThat(item.productId()).isEqualTo(created.client().productId());
        assertThat(item.redirectUris()).containsExactly(uri);
        assertThat(mapper.writeValueAsString(page) + rotation + logs.getAll()
                + jdbc.queryForList("SELECT * FROM iam_audit_log"))
                .doesNotContain(rotation.clientSecret(), created.clientSecret(), saved.getClientSecret());
    }

    @Test
    void miniConfigurationCannotChangeTypeOrIssueSecret() {
        var created = clients.register(actor, mini);
        String id = created.client().clientId();
        clients.setStatus(actor, id, ClientService.Status.DISABLED);
        var config = mapper.createObjectNode().put("wechat_app_id", "wx2").put("wechat_app_secret_ref", "WX_REF");
        clients.configure(actor, id, config);
        assertThatThrownBy(() -> clients.rotateSecret(actor, id)).hasMessage("INVALID_REQUEST");
        var wrong = mapper.createObjectNode();
        wrong.putArray("redirect_uris").add("https://example.org");
        assertThatThrownBy(() -> clients.configure(actor, id, wrong)).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> clients.configure(actor, id, config.put("client_id", id))).hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> clients.setStatus(UUID.randomUUID(), id, ClientService.Status.ACTIVE))
                .hasMessage("FORBIDDEN_ADMIN_SCOPE");
        var item = clients.list(actor, 1, 1, id).items().getFirst();
        assertThat(item.wechatAppId()).isEqualTo("wx2");
        assertThat(item.wechatAppSecretRef()).isEqualTo("WX_REF");
        assertThat(item.status()).isEqualTo("DISABLED");
        assertThat(item.redirectUris()).isEmpty();
        assertThat(repository.findByClientId(id).getClientSecret()).isNull();
        assertThat(clients.list(actor, 1, 1, ClientIds.ADMIN_WEB).items().getFirst().productId()).isNull();
    }

    @Test
    void listUsesOneSnapshotDuringRegistration(@Autowired TransactionTemplate transaction,
                                               @Autowired AccountAccessService access,
                                               @Autowired SecurityAudit audit, @Autowired Clock clock) {
        String name = UUID.randomUUID().toString();
        var reader = spy(jdbc);
        // 首条分页 SQL 执行后提交首个匹配项。如果计数和明细拆开，两者将不一致。
        doAnswer(call -> {
            Object result = call.callRealMethod();
            CompletableFuture.runAsync(() -> clients.register(actor, mini.put("client_name", name))).join();
            return result;
        }).doCallRealMethod().when(reader).query(anyString(), any(PreparedStatementSetter.class),
                any(ResultSetExtractor.class));
        var page = new ClientService(reader, transaction, access, audit, clock).list(actor, 1, 10, name);
        assertThat(page.total()).isZero();
        assertThat(page.items()).isEmpty();
        assertThat(clients.list(actor, 1, 10, name).total()).isOne();
    }

    @Test
    void validatesEncodedCallbacksBeforeRegistrationAndReplacement() {
        String invalid = "https://app.example/cb?tag=a=b";
        String encoded = "https://app.example/cb?tag=a%3Db";
        web.putArray("redirect_uris").add(invalid);
        assertThatThrownBy(() -> clients.register(actor, web)).hasMessage("INVALID_REDIRECT_URI");
        web.putArray("redirect_uris").add(encoded);
        String id = clients.register(actor, web).client().clientId();
        var config = mapper.createObjectNode();
        config.putArray("redirect_uris").add(invalid);
        assertThatThrownBy(() -> clients.configure(actor, id, config)).hasMessage("INVALID_REDIRECT_URI");
        assertThat(repository.findByClientId(id).getRedirectUris()).containsExactly(encoded);
    }

    @Test
    void rejectsCallbacksRewrittenByAuthorizationResponse() {
        String id = clients.register(actor, web).client().clientId();
        var before = repository.findByClientId(id).getRedirectUris();
        for (String uri : new String[]{"https://app.example/a//cb", "https://app.example/cb?a=1&b=2&a=3"}) {
            web.putArray("redirect_uris").add(uri);
            assertThatThrownBy(() -> clients.register(actor, web)).hasMessage("INVALID_REDIRECT_URI");
            var config = mapper.createObjectNode();
            config.putArray("redirect_uris").add(uri);
            assertThatThrownBy(() -> clients.configure(actor, id, config)).hasMessage("INVALID_REDIRECT_URI");
        }
        assertThat(repository.findByClientId(id).getRedirectUris()).isEqualTo(before);
    }

    @Test
    void adminReplacementPreservesBootstrapRestrictions() {
        var before = repository.findByClientId(ClientIds.ADMIN_WEB).getRedirectUris();
        var config = mapper.createObjectNode();
        for (String invalid : new String[]{"http://admin.test/cb", "https://user@admin.test/cb",
                "https://admin.test:0/cb", "https://admin.test:65536/cb", "https:/cb"}) {
            config.putArray("redirect_uris").add("https://admin.test/cb").add(invalid);
            assertThatThrownBy(() -> clients.configure(actor, ClientIds.ADMIN_WEB, config))
                    .hasMessage("INVALID_REDIRECT_URI");
        }
        assertThat(repository.findByClientId(ClientIds.ADMIN_WEB).getRedirectUris()).isEqualTo(before);
    }

    @Test
    void rejectsSecretAssignmentsOnBothWritePaths() {
        String assignment = "WECHAT_APP_SECRET=" + "a".repeat(32);
        var config = mapper.createObjectNode().put("wechat_app_id", "wx2")
                .put("wechat_app_secret_ref", assignment);
        String id = clients.register(actor, mini).client().clientId();
        assertThatThrownBy(() -> clients.register(actor, mini.put("wechat_app_secret_ref", assignment)))
                .hasMessage("INVALID_REQUEST");
        assertThatThrownBy(() -> clients.configure(actor, id, config)).hasMessage("INVALID_REQUEST");
        assertThat(clients.list(actor, 1, 1, id).items().getFirst().wechatAppSecretRef())
                .isEqualTo("WECHAT_REPORT_APP_SECRET");
    }

    @Test
    void rejectsNamesThatSasWouldReplace() {
        assertThatThrownBy(() -> clients.register(actor, mini.put("client_name", "\u001c")))
                .hasMessage("INVALID_REQUEST");
    }

    @Test
    void rejectsNonCanonicalProductIdBeforeLookup() {
        mini.put("product_id", "AAAAAAAA-0000-4000-8000-000000000000");
        assertThatThrownBy(() -> clients.register(actor, mini)).hasMessage("INVALID_REQUEST");
    }

    private int count() {
        return jdbc.queryForObject("SELECT count(*) FROM oauth2_registered_client", Integer.class);
    }
}
