package com.iam.auth;

import java.util.UUID;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.client.ClientService;
import com.iam.support.ContainerIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.*;

@TestPropertySource(properties = "WECHAT_REPORT_APP_SECRET=mock-wechat-secret")
class WechatRegistrationsIT extends ContainerIntegrationTest {
    @Autowired WechatRegistrations registrations;
    @Autowired JdbcTemplate jdbc;
    @Autowired ClientService clients;

    @Test
    void resolvesRegisteredProductWithoutFormAndRequiresServerConfiguredSecrets() {
        var actor = jdbc.queryForObject("""
                UPDATE iam_account SET must_change_password=false
                WHERE platform_role='PLATFORM_SUPER_ADMIN' RETURNING account_id
                """, UUID.class);
        var product = jdbc.queryForObject("INSERT INTO iam_product(product_code,product_name) VALUES ('POS','收银') RETURNING id", UUID.class);
        var body = new ObjectMapper().createObjectNode().put("client_name", "收银").put("product_id", product.toString())
                .put("client_type", "WECHAT_MINI").put("wechat_app_id", "wx123")
                .put("wechat_app_secret_ref", "WECHAT_REPORT_APP_SECRET");
        var id = clients.register(actor, body).client().clientId();
        var mapping = registrations.requireActiveProduct(id).mapping();
        assertThat(mapping.productId()).isEqualTo(product);
        assertThat(mapping.productCode()).isEqualTo("POS");
        assertThat(registrations.app(mapping).appSecret()).isEqualTo("mock-wechat-secret");
        assertThat(mapping.toString()).doesNotContain("wx123", "WECHAT_REPORT_APP_SECRET");
        var web = new ObjectMapper().createObjectNode().put("client_name", "收银").put("product_id", product.toString())
                .put("client_type", "WEB");
        web.putArray("redirect_uris").add("https://pos.test/callback");
        var webId = clients.register(actor, web).client().clientId();
        assertThatThrownBy(() -> registrations.requireActiveProduct(webId)).hasMessage("ACCESS_DENIED");
        assertThatThrownBy(() -> registrations.requireActiveProduct("iam-admin-web")).hasMessage("INVALID_REQUEST");
        jdbc.update("UPDATE iam_product SET status='DISABLED' WHERE id=?", product);
        var registered = registrations.registered(id);
        assertThat(registered.mapping()).isEqualTo(mapping);
        assertThat(registered.productActive()).isFalse();
        assertThatThrownBy(() -> registrations.requireActiveProduct(id)).hasMessage("ACCESS_DENIED");
        jdbc.update("UPDATE iam_product SET status='ACTIVE' WHERE id=?", product);
        jdbc.update("UPDATE iam_client_metadata SET wechat_app_secret_ref='IAM_JWK_KEK' WHERE client_type='WECHAT_MINI'");
        assertThatThrownBy(() -> registrations.app(registrations.requireActiveProduct(id).mapping()))
                .hasMessage("AUTH_STATE_UNAVAILABLE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_external_identity", Integer.class)).isZero();
    }
}
