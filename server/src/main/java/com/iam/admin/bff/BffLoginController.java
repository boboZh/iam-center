package com.iam.admin.bff;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InternalJson;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

@RestController
final class BffLoginController {
    private static final Duration TTL = Duration.ofMinutes(5);
    private static final String PRE = "pre";
    private static final DefaultRedisScript<Long> CONSUME = new DefaultRedisScript<>("""
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
            return redis.call('DEL', KEYS[1])
            """, Long.class);
    private static final DefaultRedisScript<Long> BEGIN = new DefaultRedisScript<>("""
            local current = redis.call('GET', KEYS[1])
            if not current or (current ~= 'pre' and string.sub(current,1,6) ~= 'login:') then return 0 end
            redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
            return 1
            """, Long.class);
    private final AdminBffClient client;
    private final BffBrowser browser;
    private final JdbcRegisteredClientRepository registered;
    private final StringRedisTemplate redis;
    private final ObjectMapper json;
    private final BffTokens tokens;
    private final BffSessions sessions;
    private final BffAuthorized authorized;

    BffLoginController(AdminBffClient client, BffBrowser browser, JdbcTemplate jdbc, StringRedisTemplate redis,
                       ObjectMapper json, BffTokens tokens, BffSessions sessions, BffAuthorized authorized) {
        this.client = client;
        this.browser = browser;
        this.registered = new JdbcRegisteredClientRepository(jdbc);
        this.redis = redis;
        this.json = json;
        this.tokens = tokens;
        this.sessions = sessions;
        this.authorized = authorized;
    }

    record Login(String entry, String state, String nonce, String verifier, String redirect) {
        String destination() { return "/" + entry; }
        @Override public String toString() { return "BffLogin[REDACTED]"; }
    }

    @GetMapping(value = "/bff/admin/session", produces = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> session(HttpServletRequest request, HttpServletResponse servletResponse) {
        browser.requireConfiguration();
        String site = request.getHeader("Sec-Fetch-Site");
        if ((site != null && !"same-origin".equals(site)) || request.getHeader(HttpHeaders.AUTHORIZATION) != null) {
            throw BffBrowser.denied();
        }
        String cookie = BffBrowser.cookie(request);
        try {
            var response = ResponseEntity.ok().cacheControl(CacheControl.noStore());
            String saved = cookie == null ? null : redis.opsForValue().get(BffBrowser.key(cookie));
            if (BffSessions.authenticatedOrRefreshing(saved)) {
                var view = authorized.view(cookie, servletResponse);
                if ("TENANT_ADMIN".equals(view.role())) {
                    response.header(HttpHeaders.SET_COOKIE, AdminWorkspace.cookie(cookie));
                    response.header("X-IAM-Workspace", "TENANT_ADMIN");
                }
                return response.header(BffBrowser.CSRF, BffBrowser.csrf(cookie)).body(view);
            }
            if (saved == null) {
                cookie = BffBrowser.random();
                if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(BffBrowser.key(cookie), PRE, TTL))) throw unavailable();
                response.header(HttpHeaders.SET_COOKIE, BffBrowser.setCookie(cookie));
            }
            return response.header(BffBrowser.CSRF, BffBrowser.csrf(cookie)).body(Map.of("authenticated", false));
        } catch (DataAccessException failure) {
            throw unavailable();
        }
    }

    @GetMapping("/bff/admin/callback")
    ResponseEntity<Void> callback(HttpServletRequest request) {
        browser.requireConfiguration();
        String cookie = BffBrowser.cookie(request);
        if (cookie == null || request.getHeader(HttpHeaders.AUTHORIZATION) != null) throw invalid();
        String state = single(request, "state");
        boolean denied = request.getParameterMap().containsKey("error");
        String code = single(request, denied ? "error" : "code");
        if (denied && request.getParameterMap().containsKey("code")) throw invalid();
        String fixed = URI.create(browser.redirect).getRawQuery();
        if (fixed != null && !fixed.isEmpty() && !request.getQueryString().startsWith(fixed + "&")) throw invalid();
        try {
            String key = BffBrowser.key(cookie);
            String encoded = redis.opsForValue().get(key);
            if (encoded == null || !encoded.startsWith("login:")) throw invalid();
            var login = json.readValue(encoded.substring(6), Login.class);
            if (!browser.redirect.equals(login.redirect()) || !login.state().equals(state)
                    || !("platform".equals(login.entry()) || "tenant".equals(login.entry()))) throw invalid();
            // 在兑换前提交消费，授权拒绝和结果不明也不能重放。只删除读到的这一次事务。
            if (!Long.valueOf(1).equals(redis.execute(CONSUME, List.of(key), encoded))) throw invalid();
            if (denied) throw BffBrowser.denied();
            var session = tokens.exchange(login, code);
            BffFailureAudit.authenticated(session.claims());
            String rotated = sessions.create(session);
            return ResponseEntity.status(HttpStatus.FOUND).cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.SET_COOKIE, BffBrowser.setCookie(rotated))
                    .header("Referrer-Policy", "no-referrer")
                    .location(URI.create(login.destination())).build();
        } catch (DataAccessException | IOException failure) {
            throw unavailable();
        }
    }

    private static String single(HttpServletRequest request, String name) {
        String[] values = request.getParameterValues(name);
        if (values == null || values.length != 1 || values[0].isBlank()) throw invalid();
        return values[0];
    }

    @PostMapping(value = "/bff/admin/login", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<?> login(HttpServletRequest request) {
        browser.requireConfiguration();
        String cookie = browser.requireWrite(request);
        if (request.getQueryString() != null || request.getHeader(HttpHeaders.AUTHORIZATION) != null) throw invalid();
        String entry = entry(request);
        try {
            var registration = registered.findByClientId(client.clientId());
            if (registration == null || !registration.getRedirectUris().contains(browser.redirect)) {
                throw new BusinessException(ErrorCode.INVALID_REDIRECT_URI);
            }
            var login = new Login(entry, BffBrowser.random(), BffBrowser.random(), BffBrowser.random(), browser.redirect);
            String url = authorizationUrl(login);
            // 同一预会话重新发起时仅保留最后一次事务，过期标识不能复活。
            String encoded = "login:" + json.writeValueAsString(login);
            if (!Long.valueOf(1).equals(redis.execute(BEGIN, List.of(BffBrowser.key(cookie)), encoded, Long.toString(TTL.toSeconds())))) {
                throw BffBrowser.denied();
            }
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("authorize", url));
        } catch (DataAccessException | IOException failure) {
            throw unavailable();
        }
    }

    private String entry(HttpServletRequest request) {
        try {
            if (!InternalJson.supportsUtf8(MediaType.parseMediaType(request.getContentType()))) throw invalid();
            var body = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                    DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY).readTree(InternalJson.utf8Body(request.getInputStream()));
            String value = body.path("entry").textValue();
            if (body.size() != 1 || !("platform".equals(value) || "tenant".equals(value))) throw invalid();
            return value;
        } catch (IOException | IllegalArgumentException malformed) {
            throw invalid();
        }
    }

    private String authorizationUrl(Login login) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(login.verifier().getBytes(StandardCharsets.US_ASCII));
            return UriComponentsBuilder.fromUriString(browser.issuer.replaceAll("/$", "") + "/oauth2/authorize")
                    .queryParam("response_type", "code").queryParam("client_id", client.clientId())
                    .queryParam("redirect_uri", UriUtils.encode(login.redirect(), StandardCharsets.UTF_8))
                    .queryParam("scope", "openid%20" + login.entry()).queryParam("state", login.state())
                    .queryParam("nonce", login.nonce()).queryParam("code_challenge_method", "S256")
                    .queryParam("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(hash))
                    .build(true).toUriString();
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static BusinessException invalid() { return new BusinessException(ErrorCode.INVALID_REQUEST); }
    private static BusinessException unavailable() { return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE); }
}
