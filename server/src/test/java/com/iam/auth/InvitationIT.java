package com.iam.auth;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.sql.Timestamp;
import java.util.Map;
import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.autoconfigure.web.servlet.MockMvcPrint;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ActiveProfiles("test")
@AutoConfigureMockMvc(print = MockMvcPrint.NONE)
class InvitationIT extends WebAuthFixture {
    static final String ACCEPT = "/api/invitations/accept";
    @Autowired org.springframework.core.env.ConfigurableEnvironment environment;

    void configureEntry(String url) {
        String prefix = "iam.invitation.entries." + jdbc.queryForObject(
                "SELECT product_code FROM iam_product WHERE id=?", String.class, product) + ".";
        org.springframework.test.context.support.TestPropertySourceUtils.addInlinedPropertiesToEnvironment(
                environment, prefix + "url=" + url, prefix + "client-id=" + web.getClientId());
    }

    static final String PREVIEW = "/api/invitations/preview";
    static final String SEND = "/api/auth/sms/send";
    @Autowired InvitationFlow flow;
    @Autowired InvitationAcceptance acceptance;
    @Autowired org.springframework.transaction.support.TransactionTemplate transactions;
    @Autowired MockSmsGateway gateway;
    @Autowired InvitationHandoff handoff;

    String invite(UUID tenant, String number, UUID target) {
        String token = UUID.randomUUID().toString();
        jdbc.update("""
                INSERT INTO iam_tenant_invitation(tenant_id,phone,member_name,target_product_id,inviter_account_id,
                    token_hash,created_at,updated_at,expires_at) VALUES (?,?,'Local Name',?,?,?,?,?,?)
                """, tenant, number, target, account, SessionDigest.hash(token), Timestamp.from(clock.instant()),
                Timestamp.from(clock.instant()), Timestamp.from(clock.instant().plusSeconds(604800)));
        return token;
    }

    String anonymous() throws Exception {
        var result = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + PortalContextController.PATH))
                .header("X-Portal-Page", "invitation").build(), HttpResponse.BodyHandlers.ofString());
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(result.body()).contains("ANONYMOUS");
        assertThat(result.headers().firstValue("X-CSRF-Token")).contains(PortalSession.csrf(cookie(result)));
        return cookie(result);
    }

    private InvitationFlow.Visitor visitor(String cookie) {
        var request = new org.springframework.mock.web.MockHttpServletRequest();
        request.setCookies(new jakarta.servlet.http.Cookie(PortalSession.COOKIE, cookie));
        request.addHeader("Origin", "https://iam.test");
        request.addHeader("X-CSRF-Token", PortalSession.csrf(cookie));
        return flow.visitor(request);
    }

    String send(String token, String cookie, String number) throws Exception {
        var result = post(SEND, cookie, Map.of("purpose", "ACCEPT_INVITATION", "invitation_token", token));
        assertThat(result.statusCode()).isEqualTo(204);
        return gateway.take(number, SmsPurpose.ACCEPT_INVITATION);
    }

    private String createLink(String url, String admin, String number) throws Exception {
        var result = bearerPost(url, admin, json.writeValueAsString(Map.of("phone", number,
                "target_product_id", product, "member_name", "New member")));
        assertThat(result.statusCode()).isEqualTo(200);
        var link = URI.create(json.readTree(result.body()).get("invitation_url").asText());
        assertThat(link.getQuery()).isNull();
        return link.getFragment().substring("invitation_token=".length());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void removalRetiresPendingInviteLeftByLegacyAdd(boolean expired) throws Exception {
        UUID tenant = tenantAdmin();
        String admin = adminToken(tenant);
        String base = "/api/admin/tenants/" + tenant;
        String number = Long.toString(PHONES.incrementAndGet());
        String original = createLink(base + "/invitations", admin, number);
        String unrelated = createLink(base + "/invitations", admin, Long.toString(PHONES.incrementAndGet()));
        String otherTenant = invite(subscribedTenant(), number, product);
        // 升级前遗留的成员和待接受邀请。新版本不能再通过旧接口制造此状态。
        UUID person = jdbc.queryForObject("""
                INSERT INTO iam_account(phone,display_name,account_type)
                VALUES (?,'Legacy','PERSONAL') RETURNING account_id
                """, UUID.class, number);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id) VALUES (?,?)", person, tenant);
        if (expired) {
            jdbc.update("""
                    UPDATE iam_tenant_invitation SET created_at=created_at-interval '7 days', expires_at=created_at
                    WHERE token_hash=?
                    """, SessionDigest.hash(original));
        }
        var remove = HttpRequest.newBuilder(URI.create("http://localhost:" + port + base + "/members/" + person))
                .header("Authorization", "Bearer " + admin).DELETE().build();
        assertThat(http.send(remove, HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(204);

        String session = portal.create(person, 1).cookie();
        assertThat(post(ACCEPT, session, Map.of("invitation_token", original, "confirm", true)).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT status FROM iam_tenant_invitation WHERE token_hash=?",
                String.class, SessionDigest.hash(original))).isEqualTo(expired ? "EXPIRED" : "REVOKED");
        assertThat(jdbc.queryForObject("SELECT status FROM iam_account_tenant WHERE tenant_id=? AND account_id=?",
                String.class, tenant, person)).isEqualTo("REMOVED");
        assertThat(flow.lookup(unrelated, false).tenant()).isEqualTo(tenant);
        assertThat(flow.lookup(otherTenant, false).phone()).isEqualTo(number);
        String replacement = createLink(base + "/invitations", admin, number);
        assertThat(post(ACCEPT, session, Map.of("invitation_token", replacement, "confirm", true)).statusCode()).isEqualTo(200);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://app.test/@team/start", "https://app.test/dir/%2e%2e/callback",
            "https://app.test:443/callback", "https://APP.test/callback", "https://app.test/start/../callback"})
    void invalidProductEntryKeepsMembership(String entry) throws Exception {
        configureEntry(entry);
        UUID tenant = subscribedTenant();
        String token = invite(tenant, phone, product);
        var response = post(ACCEPT, portal.create(account, 1).cookie(), Map.of("invitation_token", token, "confirm", true));
        assertThat(response.statusCode()).isEqualTo(200);
        var result = json.readTree(response.body());
        assertThat(result.path("next").asText()).isEqualTo("UNAVAILABLE");
        assertThat(result.path("reason").asText()).isEqualTo("ACCESS_DENIED");
        assertThat(result.path("tenant_id").asText()).isEqualTo(tenant.toString());
        assertThat(result.path("target_product_id").asText()).isEqualTo(product.toString());
        assertThat(result.size()).isEqualTo(4);
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account_tenant WHERE tenant_id=?", UUID.class, tenant))
                .containsExactly(account);
    }

    @Test
    void delayedHandoffDoesNotExtendAnonymousDeadline() throws Exception {
        configureEntry("https://app.test/start");
        UUID tenant = subscribedTenant();
        String token = invite(tenant, phone, product);
        String guest = anonymous();
        var verified = flow.verify(visitor(guest), flow.lookup(token, true), send(token, guest, phone));
        var joined = acceptance.accept(verified);
        var delay = java.time.Duration.ofMinutes(5);
        clock.advance(delay);
        try {
            var response = handoff.finish(verified, joined);
            assertThat(response.getHeaders().containsKey("Set-Cookie")).isFalse();
            assertThat(json.valueToTree(response.getBody()).path("next").asText()).isEqualTo("UNAVAILABLE");
            assertThat(jdbc.queryForList("SELECT session_hash FROM iam_sso_session WHERE account_id=?", account)).isEmpty();
            assertThat(jdbc.queryForList("SELECT status FROM iam_account_tenant WHERE tenant_id=?", String.class, tenant))
                    .containsExactly("ACTIVE");
        } finally {
            clock.advance(delay.negated());
        }
    }

    @Test
    void incompleteAuthorizationParametersCannotStartOrdinaryLogin(
            @Autowired MockMvc mvc) throws Exception {
        tenant("MEMBER", 0);
        var request = org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/oauth2/authorize")
                .cookie(new jakarta.servlet.http.Cookie(PortalSession.COOKIE, portal.create(account, 1).cookie()))
                .requestAttr(org.apache.catalina.Globals.PARAMETER_PARSE_FAILED_ATTR, true);
        parameters("business").forEach((name, value) -> request.queryParam(name, value));
        var response = mvc.perform(request).andReturn().getResponse();
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getHeader("Location")).isNull();
        assertThat(response.getContentAsString()).contains("INVALID_REQUEST");
        assertThat(jdbc.queryForList("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", account)).isEmpty();
    }

    @Test
    void invitationExpiresAtThePublishedSecond() throws Exception {
        UUID tenant = tenantAdmin();
        String admin = adminToken(tenant);
        String base = "/api/admin/tenants/" + tenant + "/invitations";
        String number = Long.toString(PHONES.incrementAndGet());
        var initial = clock.instant();
        try {
            clock.advance(java.time.Duration.ofMillis(500));
            String token = createLink(base, admin, number);
            var published = java.time.Instant.ofEpochSecond(flow.lookup(token, false).preview().expires_at());
            clock.advance(java.time.Duration.between(clock.instant(), published));
            assertThatThrownBy(() -> flow.lookup(token, true)).isInstanceOfSatisfying(BusinessException.class,
                    failure -> assertThat(failure.code()).isEqualTo(ErrorCode.INVALID_CREDENTIALS));
            assertThat(post(PREVIEW, anonymous(), Map.of("invitation_token", token)).statusCode()).isEqualTo(401);
            String freshAdmin = adminToken(tenant);
            var expired = get(base + "?status=EXPIRED", freshAdmin, null);
            assertThat(json.readTree(expired.body()).path("total").asInt()).isEqualTo(1);
            assertThat(createLink(base, freshAdmin, number)).isNotEqualTo(token);
        } finally {
            clock.advance(java.time.Duration.between(clock.instant(), initial));
        }
    }

    @Test
    void adminInvitationToFirstCompanyRemovalAndRejoinAcrossHttp() throws Exception {
        UUID tenant = tenantAdmin();
        configureEntry("https://app.test/start");
        String admin = adminToken(tenant);
        String url = "/api/admin/tenants/" + tenant + "/invitations";
        String number = Long.toString(PHONES.incrementAndGet());
        String first = createLink(url, admin, number);
        String directory = "/api/admin/tenants/" + tenant + "/members?keyword=" + number;
        var pending = get(directory, admin, null);
        assertThat(pending.statusCode()).isEqualTo(200);
        assertThat(json.readTree(pending.body()).get("total").asInt()).isZero();
        String browser = anonymous();
        assertThat(post(PREVIEW, browser, Map.of("invitation_token", first)).statusCode()).isEqualTo(200);
        var joined = post(ACCEPT, browser, Map.of("invitation_token", first, "confirm", true,
                "code", send(first, browser, number)));
        assertThat(joined.statusCode()).isEqualTo(200);
        assertThat(joined.body()).contains("OPEN_PRODUCT");
        var existing = bearerPost(url, admin, json.writeValueAsString(Map.of("phone",number)));
        assertThat(existing.statusCode()).isEqualTo(409);
        UUID person = jdbc.queryForObject("SELECT account_id FROM iam_account WHERE phone=? AND password_hash IS NULL",
                UUID.class, number);
        var accepted = get(directory, admin, null);
        assertThat(accepted.statusCode()).isEqualTo(200);
        assertThat(json.readTree(accepted.body()).at("/items/0/account_id").asText()).isEqualTo(person.toString());
        assertThat(accepted.body()).doesNotContain("initial_password", number);
        var delete = HttpRequest.newBuilder(URI.create("http://localhost:" + port +
                "/api/admin/tenants/" + tenant + "/members/" + person)).header("Authorization", "Bearer " + admin);
        assertThat(http.send(delete.DELETE().build(), HttpResponse.BodyHandlers.ofString()).statusCode()).isEqualTo(204);
        assertThat(jdbc.queryForObject("SELECT join_invitation_id IS NULL FROM iam_account_tenant WHERE account_id=?",
                Boolean.class, person)).isTrue();
        String second = createLink(url, admin, number);
        assertThat(post(ACCEPT, cookie(joined), Map.of("invitation_token", first, "confirm", true)).statusCode()).isEqualTo(409);
        var restored = post(ACCEPT, cookie(joined), Map.of("invitation_token", second, "confirm", true));
        assertThat(restored.statusCode()).isEqualTo(200);
        assertThat(restored.body()).contains("OPEN_PRODUCT");
        assertThat(jdbc.queryForObject("""
                SELECT membership_version=3 AND iam_role='MEMBER' AND status='ACTIVE' AND removed_at IS NULL
                FROM iam_account_tenant WHERE account_id=? AND tenant_id=?
                """, Boolean.class, person, tenant)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM iam_account_tenant WHERE tenant_id=? AND iam_role='TENANT_ADMIN'",
                Integer.class, tenant)).isOne();
    }

    @Test
    void anonymousPreviewAndSmsAreNonMutating() throws Exception {
        String number = Long.toString(PHONES.incrementAndGet());
        String token = invite(subscribedTenant(), number, product);
        String cookie = anonymous();
        var body = Map.of("invitation_token", token);
        for (int i=0; i<2; i++) {
            var response = post(PREVIEW, cookie, body);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(json.readTree(response.body()).size()).isEqualTo(4);
            assertThat(response.body()).contains("137****", "test", "tenant").doesNotContain(number, "Local Name", token);
        }
        assertThat(post(PREVIEW, cookie, Map.of("invitation_token", "bad")).statusCode()).isEqualTo(401);
        assertThat(post(SEND, cookie, Map.of("purpose", "ACCEPT_INVITATION", "invitation_token", token,
                "phone", phone)).statusCode()).isEqualTo(400);
        String code = send(token, cookie, number);
        var pending = flow.lookup(token, true);
        var guest = visitor(cookie);
        var other = flow.lookup(invite(subscribedTenant(), number, null), true);
        assertThatThrownBy(() -> flow.verify(guest, other, code)).isInstanceOf(BusinessException.class);
        flow.verify(guest, pending, code);
        assertThatThrownBy(() -> flow.verify(guest, pending, code)).isInstanceOf(BusinessException.class);
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone=?", number)).isEmpty();
        assertThat(jdbc.queryForList("SELECT status FROM iam_tenant_invitation WHERE phone=?", String.class, number))
                .containsExactly("PENDING", "PENDING");
        jdbc.update("UPDATE iam_tenant_invitation SET status='REVOKED',revoked_at=created_at WHERE phone=?", number);
        assertThat(post(PREVIEW, cookie, body).statusCode()).isEqualTo(401);
    }

    @Test
    void onlyVerifiedPersonalAccountsCanBeResolvedInTheJoinTransaction() throws Exception {
        String number = Long.toString(PHONES.incrementAndGet());
        String token = invite(subscribedTenant(), number, null);
        String cookie = anonymous();
        var guest = visitor(cookie);
        var verified = flow.verify(guest, flow.lookup(token, true), send(token, cookie, number));
        transactions.executeWithoutResult(tx -> {
            var created = acceptance.resolve(verified);
            assertThat(jdbc.queryForObject("""
                    SELECT account_type='PERSONAL' AND status='ACTIVE' AND password_hash IS NULL
                        AND NOT must_change_password AND display_name=?
                    FROM iam_account WHERE account_id=?
                    """, Boolean.class, verified.invitation().preview().phone_masked(), created.account())).isTrue();
            tx.setRollbackOnly();
        });
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone=?", number)).isEmpty();
        jdbc.update("""
                INSERT INTO iam_external_identity(account_id,provider,app_id,openid)
                VALUES (?,'WECHAT_MINI','test','test')
                """, account);
        String snapshot = """
                SELECT to_jsonb(a),to_jsonb(e) AS binding FROM iam_account a
                JOIN iam_external_identity e USING(account_id) WHERE account_id=?
                """;
        var before = jdbc.queryForMap(snapshot, account);
        var session = portal.create(account, 1).identity();
        var visitor = new InvitationFlow.Visitor(session.hash(), session, null);
        var existing = flow.verify(visitor, flow.lookup(invite(subscribedTenant(), phone, null), true), null);
        transactions.executeWithoutResult(tx -> assertThat(acceptance.resolve(existing).account()).isEqualTo(account));
        assertThat(jdbc.queryForMap(snapshot, account)).isEqualTo(before);
        portal.logout(session);
        assertThatThrownBy(() -> transactions.execute(tx -> acceptance.resolve(existing)))
                .isInstanceOfSatisfying(BusinessException.class, e -> assertThat(e.code()).isEqualTo(ErrorCode.SESSION_REVOKED));
    }

    private InvitationFlow.Verified verified(String token, String number) throws Exception {
        String browser = anonymous();
        var guest = visitor(browser);
        return flow.verify(guest, flow.lookup(token, true), send(token, browser, number));
    }

    @Test
    void onlyOneConcurrentConfirmationCreatesTheAccountAndMember() throws Exception {
        String number = Long.toString(PHONES.incrementAndGet());
        UUID tenant = subscribedTenant();
        String token = invite(tenant, number, null);
        var verified = verified(token, number);
        java.util.function.Supplier<String> attempt = () -> {
            try {
                acceptance.accept(verified);
                return "OK";
            } catch (BusinessException rejection) {
                return rejection.code().name();
            }
        };
        var other = java.util.concurrent.CompletableFuture.supplyAsync(attempt);
        assertThat(java.util.List.of(attempt.get(), other.get(10, java.util.concurrent.TimeUnit.SECONDS)))
                .containsExactlyInAnyOrder("OK", "RESOURCE_CONFLICT");
        assertThat(jdbc.queryForList("""
                SELECT m.account_id FROM iam_account a JOIN iam_account_tenant m USING(account_id)
                JOIN iam_tenant_invitation i ON i.invitation_id=m.join_invitation_id
                WHERE a.phone=? AND a.password_hash IS NULL AND m.tenant_id=? AND m.member_name='Local Name'
                  AND m.iam_role='MEMBER' AND i.status='ACCEPTED' AND i.accepted_account_id=a.account_id
                """, UUID.class, number, tenant)).hasSize(1);
        assertThatThrownBy(() -> flow.lookup(token, true)).isInstanceOfSatisfying(BusinessException.class,
                e -> assertThat(e.code()).isEqualTo(ErrorCode.RESOURCE_CONFLICT));
    }

    @Test
    void databaseFailureRollsBackAllThreeWrites() throws Exception {
        String number = Long.toString(PHONES.incrementAndGet());
        UUID tenant = subscribedTenant();
        var verified = verified(invite(tenant, number, null), number);
        jdbc.execute("ALTER TABLE iam_tenant_invitation ADD CONSTRAINT reject_accept CHECK (status<>'ACCEPTED') NOT VALID");
        try {
            assertThatThrownBy(() -> acceptance.accept(verified))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        } finally {
            jdbc.execute("ALTER TABLE iam_tenant_invitation DROP CONSTRAINT reject_accept");
        }
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account WHERE phone=?", number)).isEmpty();
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account_tenant WHERE tenant_id=?", tenant)).isEmpty();
        assertThat(jdbc.queryForObject("SELECT status FROM iam_tenant_invitation WHERE phone=?", String.class, number))
                .isEqualTo("PENDING");
    }

    @Test
    void removalRequiresFreshInviteAndOldSessionDoesNotRevive() throws Exception {
        UUID tenant = tenant("MEMBER", 0);
        UUID other = tenant("MEMBER", 1);
        var old = businessSession(tenant);
        UUID original = jdbc.queryForObject("""
                UPDATE iam_account_tenant SET status='REMOVED',removed_at=now(),membership_version=2,iam_role='TENANT_ADMIN'
                WHERE account_id=? AND tenant_id=? RETURNING id
                """, UUID.class, account, tenant);
        var confirmed = verified(invite(tenant, phone, product), phone);
        assertThat(acceptance.accept(confirmed).account()).isEqualTo(account);
        assertThat(jdbc.queryForObject("""
                SELECT status='ACTIVE' AND removed_at IS NULL AND iam_role='MEMBER' AND membership_version=3
                  AND join_invitation_id=? FROM iam_account_tenant WHERE id=?
                """, Boolean.class, confirmed.invitation().id(), original)).isTrue();
        var key = new com.iam.infrastructure.AuthStateKey("iam:membership:" + account + ":" + tenant);
        assertThat(redis.opsForValue().get(key.value())).isEqualTo(key.readSnapshot(jdbc));
        assertThat(get("/api/iam/me", old.accessToken().getTokenValue(), null).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("SELECT membership_version FROM iam_account_tenant WHERE tenant_id=?",
                Long.class, other)).isOne();
    }

    @Test
    void disabledMemberOrAccountCannotJoin() throws Exception {
        UUID tenant = subscribedTenant();
        var confirmed = verified(invite(tenant, phone, null), phone);
        jdbc.update("UPDATE iam_account SET status='DISABLED' WHERE account_id=?", account);
        assertThatThrownBy(() -> acceptance.accept(confirmed)).hasMessage("ACCESS_DENIED");
        jdbc.update("UPDATE iam_account SET status='ACTIVE' WHERE account_id=?", account);
        jdbc.update("INSERT INTO iam_account_tenant(account_id,tenant_id,status) VALUES (?,?,'DISABLED')", account, tenant);
        assertThatThrownBy(() -> acceptance.accept(confirmed)).hasMessage("ACCESS_DENIED");
        assertThat(jdbc.queryForObject("SELECT status FROM iam_tenant_invitation WHERE tenant_id=?", String.class, tenant))
                .isEqualTo("PENDING");
        assertThat(jdbc.queryForObject("SELECT status FROM iam_account_tenant WHERE tenant_id=?", String.class, tenant))
                .isEqualTo("DISABLED");
    }

    @Test
    void wrongSmsAuditsBothVerificationAndInvitationWithoutDisclosingTheNumber() throws Exception {
        UUID tenant = subscribedTenant();
        String guest = anonymous();
        String token = invite(tenant, phone, null);
        String code = send(token, guest, phone);
        String wrong = code.equals("000000") ? "000001" : "000000";
        var failed = post(ACCEPT, guest, Map.of("invitation_token", token, "confirm", true, "code", wrong));
        assertThat(failed.statusCode()).isEqualTo(401);
        String request = json.readTree(failed.body()).get("request_id").asText();
        assertThat(jdbc.queryForList("""
                SELECT action FROM iam_audit_log WHERE request_id=? AND result='FAILURE' AND summary='INVALID_CREDENTIALS'
                """, String.class, request)).containsExactlyInAnyOrder("SMS_VERIFY", "INVITATION_ACCEPT");
        assertThat(jdbc.queryForList("SELECT target,summary FROM iam_audit_log WHERE request_id=?", request).toString())
                .doesNotContain(phone, token);
        assertThat(jdbc.queryForList("SELECT account_id FROM iam_account_tenant WHERE tenant_id=?", tenant)).isEmpty();
    }

    @Test
    void acceptRequiresExplicitConfirmationAndRespectsCurrentIdentity() throws Exception {
        String session = portal.create(account, 1).cookie();
        String token = invite(subscribedTenant(), phone, null);
        for (var wrong : java.util.List.of("true", false, 1)) {
            assertThat(post(ACCEPT, session, Map.of("invitation_token", token, "confirm", wrong))
                    .statusCode()).isEqualTo(400);
        }
        var body = Map.of("invitation_token", token, "confirm", true);
        assertThat(post(ACCEPT, anonymous(), body).statusCode()).isEqualTo(401);
        assertThat(post(ACCEPT, session, Map.of("invitation_token", token, "confirm", true, "iam_role","TENANT_ADMIN"))
                .statusCode()).isEqualTo(400);
        var result = post(ACCEPT, session, body);
        assertThat(result.statusCode()).isEqualTo(200);
        assertThat(json.readTree(result.body()).size()).isEqualTo(2);
        assertThat(result.body()).contains("JOINED");
        assertThat(post(ACCEPT, session, body).statusCode()).isEqualTo(409);
        assertThat(post(PREVIEW, session, Map.of("invitation_token", token)).statusCode()).isEqualTo(401);
        assertThat(jdbc.queryForObject("""
                SELECT count(*) FROM iam_audit_log WHERE actor_id=? AND action='INVITATION_ACCEPT' AND result='SUCCESS'
                """, Integer.class, account)).isOne();
    }

    @Test
    void unavailableKeepsMembershipWithoutPickingAnotherTenant() throws Exception {
        UUID recent = tenant("MEMBER",0);
        jdbc.update("INSERT INTO iam_recent_tenant(account_id,product_id,tenant_id) VALUES (?,?,?)", account, product, recent);
        String session = portal.create(account, 1).cookie();
        for (String reason : java.util.List.of("PRODUCT_NOT_SUBSCRIBED", "ACCESS_DENIED")) {
            UUID invited = subscribedTenant();
            String token = invite(invited, phone, product);
            if (reason.equals("PRODUCT_NOT_SUBSCRIBED")) {
                jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", invited);
            } else configureEntry("https://other.test/");
            var result = post(ACCEPT, session, Map.of("invitation_token", token, "confirm", true));
            assertThat(result.statusCode()).isEqualTo(200);
            assertThat(result.body()).contains("UNAVAILABLE", reason, invited.toString()).doesNotContain("entry_url");
            assertThat(jdbc.queryForObject("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", UUID.class, account))
                    .isEqualTo(recent);
            assertThat(jdbc.queryForObject("SELECT account_id FROM iam_account_tenant WHERE tenant_id=?", UUID.class, invited))
                    .isEqualTo(account);
        }
    }

    @Test
    void acceptedHandoffCannotOutliveItsMembershipOrSubscription() throws Exception {
        configureEntry("https://app.test/start");
        UUID recent = tenant("MEMBER", 0);
        String session = portal.create(account, 1).cookie();
        for (String invalidation : java.util.List.of("subscription", "removed", "expired")) {
            UUID invited = subscribedTenant();
            var result = post(ACCEPT, session, Map.of("invitation_token", invite(invited, phone, product), "confirm", true));
            String handle = json.readTree(result.body()).get("invitation_context").asText();
            var params = parameters("business");
            params.put("invitation_context", handle);
            String url = "/oauth2/authorize?" + params.entrySet().stream()
                    .map(e -> encode(e.getKey()) + "=" + encode(e.getValue())).collect(java.util.stream.Collectors.joining("&"));
            if ("subscription".equals(invalidation)) {
                jdbc.update("UPDATE iam_tenant_subscription SET status='DISABLED' WHERE tenant_id=?", invited);
            } else if ("removed".equals(invalidation)) {
                jdbc.update("UPDATE iam_account_tenant SET join_invitation_id=NULL WHERE tenant_id=?", invited);
            } else {
                String key = "iam:portal:handoff:" + SessionDigest.hash(handle + ":" + SessionDigest.hash(session)
                        + ":" + account + ":" + product + ":" + web.getClientId());
                assertThat(redis.getExpire(key)).isBetween(290L, 300L);
                redis.delete(key);
            }
            assertThat(get(url, null, session).statusCode()).isEqualTo(403);
        }
        assertThat(jdbc.queryForList("SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?", UUID.class, account))
                .doesNotContain(recent);
    }

    @Test
    void smsHandoffOverridesRecentOnceAndOnlyExchangeUpdatesIt() throws Exception {
        configureEntry("https://app.test/start");
        UUID recent = tenant("MEMBER", 0);
        jdbc.update("INSERT INTO iam_recent_tenant(account_id,product_id,tenant_id) VALUES (?,?,?)", account, product, recent);
        UUID invited = subscribedTenant();
        String token = invite(invited, phone, product);
        String guest = anonymous();
        var body = Map.of("invitation_token", token, "confirm", true, "code", send(token, guest, phone));
        var response = post(ACCEPT, guest, body);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.body()).contains("OPEN_PRODUCT", "https://app.test/start", invited.toString());
        String session = cookie(response);
        assertThat(jdbc.queryForObject("SELECT authentication_method FROM iam_sso_session WHERE session_hash=?",
                String.class, SessionDigest.hash(session))).isEqualTo("INVITATION");
        assertThat(post(ACCEPT, session, body).statusCode()).isEqualTo(409);
        String context = json.readTree(response.body()).get("invitation_context").asText();
        String verifier = "v".repeat(43);
        var params = parameters("business");
        params.put("code_challenge", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                java.security.MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII))));
        params.put("invitation_context", context);
        String url = "/oauth2/authorize?" + params.entrySet().stream()
                .map(e -> encode(e.getKey()) + "=" + encode(e.getValue())).collect(java.util.stream.Collectors.joining("&"));
        assertThat(get(url, null, portal.create(account, 1).cookie()).statusCode()).isEqualTo(403);
        var authorized = get(url, null, session);
        assertThat(authorized.statusCode()).as(authorized.body()).isEqualTo(302);
        assertThat(get(url, null, session).statusCode()).isEqualTo(403);
        String preference = "SELECT tenant_id FROM iam_recent_tenant WHERE account_id=?";
        assertThat(jdbc.queryForObject(preference, UUID.class, account)).isEqualTo(recent);
        var callback = URI.create(authorized.headers().firstValue("Location").orElseThrow());
        assertThat(callback.getHost()).isEqualTo("app.test");
        String code = java.util.Arrays.stream(callback.getRawQuery().split("&")).filter(p -> p.startsWith("code="))
                .map(p -> java.net.URLDecoder.decode(p.substring(5), java.nio.charset.StandardCharsets.UTF_8))
                .findFirst().orElseThrow();
        var exchange = token(Map.of("grant_type","authorization_code","code",code,"redirect_uri",
                web.getRedirectUris().iterator().next(),"code_verifier",verifier), clientSecret);
        assertThat(exchange.statusCode()).isEqualTo(200);
        assertThat(json.readTree(exchange.body()).get("tenant_id").asText()).isEqualTo(invited.toString());
        assertThat(jdbc.queryForObject(preference, UUID.class, account)).isEqualTo(invited);
    }

    @Test
    void personalSessionMustMatchEvenWithCode() throws Exception {
        var session = portal.create(account, 1);
        var visitor = visitor(session.cookie());
        var matched = flow.lookup(invite(subscribedTenant(), phone, null), true);
        assertThat(flow.verify(visitor, matched, null).invitation()).isEqualTo(matched);
        String token = invite(subscribedTenant(), Long.toString(PHONES.incrementAndGet()), null);
        var other = flow.lookup(token, true);
        assertThatThrownBy(() -> flow.verify(visitor, other, "123456"))
                .isInstanceOfSatisfying(BusinessException.class, e -> assertThat(e.code()).isEqualTo(ErrorCode.ACCESS_DENIED));
        assertThat(post(SEND, session.cookie(), Map.of("purpose","ACCEPT_INVITATION","invitation_token",token))
                .statusCode()).isEqualTo(403);
    }
}
