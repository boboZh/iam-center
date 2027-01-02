package com.iam.auth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.common.v2.CommandConflict;
import static com.iam.common.v2.CommandConflict.Code.*;
import com.iam.infrastructure.AuthStateKey;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class WorkspaceSessions {
    public static final String COOKIE = "__Host-iam-workspace";
    static final String PRE = "__Host-iam-workspace-pre";
    private static final UUID IAM = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final DefaultRedisScript<String> CHANGE = new DefaultRedisScript<>("""
            local previous = redis.call('GET', KEYS[2])
            if previous then
                if string.sub(previous,1,64) ~= ARGV[3] then return 'conflict' end
                return string.sub(previous,65)
            end
            if ARGV[4] ~= 'true' or redis.call('GET',KEYS[1]) ~= ARGV[1] then return 'stale' end
            redis.call('SET',KEYS[1],ARGV[2],'KEEPTTL')
            redis.call('SET',KEYS[2],ARGV[3] .. ARGV[5],'PX',math.min(86400000,math.max(1,redis.call('PTTL',KEYS[1]))))
            return ARGV[5]
            """, String.class);
    private final PortalSession portal;
    private final StringRedisTemplate redis;
    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final Clock clock;

    public WorkspaceSessions(PortalSession portal, StringRedisTemplate redis, JdbcTemplate jdbc, ObjectMapper json, Clock clock) {
        this.portal = portal;
        this.redis = redis;
        this.jdbc = jdbc;
        this.json = json;
        this.clock = clock;
    }

    public record Selection(UUID tenant, UUID member, UUID role, UUID grant, long version) {}
    public record State(UUID id, UUID account, String ssoHash, long sequence, long context, Selection selected) {
        @Override public String toString() { return "Workspace[REDACTED]"; }
    }

    static String cookie(String name, String value) {
        return ResponseCookie.from(name, value).secure(true).httpOnly(true).sameSite("Lax").path("/").build().toString();
    }

    public static String value(HttpServletRequest http, String name) {
        String result = null;
        if (http.getCookies()!=null) for (var cookie : http.getCookies()) {
            if (!name.equals(cookie.getName())) continue;
            if (result!=null || !cookie.getValue().matches("[A-Za-z0-9_-]{43}")) throw expired();
            result = cookie.getValue();
        }
        if (result==null) throw expired();
        return result;
    }

    private static String key(String raw) { return "iam:workspace:" + SessionDigest.hash(raw); }
    private static BusinessException expired() { return new BusinessException(ErrorCode.SESSION_REVOKED); }
    private static BusinessException unavailable() { return new BusinessException(ErrorCode.AUTH_STATE_UNAVAILABLE); }

    private String encode(State state) {
        try { return json.writeValueAsString(state); }
        catch (JsonProcessingException rejected) { throw unavailable(); }
    }

    String create(PortalSession.Identity identity) {
        String raw = PortalFlowStore.fresh(null).cookie();
        var state = new State(UUID.randomUUID(), identity.account(), identity.hash(), portal.sequence(identity), 1, null);
        Instant expiry = validate(state);
        if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(key(raw), encode(state),
                Duration.between(clock.instant(), expiry)))) throw unavailable();
        return raw;
    }

    public String csrf(HttpServletRequest request) {
        return PortalSession.csrf(value(request, COOKIE));
    }

    public State read(HttpServletRequest request, boolean write) {
        String raw = value(request, COOKIE);
        if (write) portal.requireCsrf(request, raw);
        if (request.getHeader("Authorization")!=null) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        String serialized = redis.opsForValue().get(key(raw));
        if (serialized == null) throw expired();
        State state;
        try { state = json.readValue(serialized, State.class); }
        catch (JsonProcessingException invalid) { throw unavailable(); }
        if (state.ssoHash()==null || !state.ssoHash().equals(SessionDigest.hash(value(request, PortalSession.COOKIE)))) throw expired();
        validate(state);
        return state;
    }

    /** 专用管理端只保存已核验 BFF 的上下文，不能凭工作区 Cookie 单独登录。 */
    public State admin(String raw, UUID sid, UUID account, UUID tenant, UUID member, Instant deadline) {
        var initial = new State(sid,account,null,0,1,new Selection(tenant,member,null,null,1));
        String key = key(raw);
        redis.opsForValue().setIfAbsent(key,encode(initial),Duration.between(clock.instant(),deadline));
        var saved = redis.opsForValue().get(key);
        if (saved==null) throw expired();
        try {
            var state = json.readValue(saved,State.class);
            if (state.ssoHash()!=null || !state.id().equals(sid) || !state.account().equals(account)
                    || !state.selected().equals(initial.selected())) throw expired();
            return state;
        } catch (JsonProcessingException malformed) { throw unavailable(); }
    }

    public com.fasterxml.jackson.databind.JsonNode select(HttpServletRequest request, State current, Selection selected,
            String expected, UUID idempotency, java.util.function.Function<State,Object> render) {
        var next = new State(current.id(),current.account(),current.ssoHash(),current.sequence(),
                Math.incrementExact(current.context()),selected);
        if (current.ssoHash()!=null) validate(next);
        else if (!selected.equals(current.selected())) throw expired();
        String digest = SessionDigest.hash(expected + ":" + selected.tenant() + ":" + selected.role());
        String key = key(value(request, COOKIE));
        try {
            String result = redis.execute(CHANGE,List.of(key,key+":switch:"+idempotency),encode(current),encode(next),
                    digest,Boolean.toString(Long.toString(current.context()).equals(expected)),
                    json.writeValueAsString(render.apply(next)));
            if ("conflict".equals(result)) throw new CommandConflict(REQUEST_CONFLICT);
            if ("stale".equals(result)) throw new CommandConflict(ROLE_CONTEXT_CHANGED);
            if (result==null) throw unavailable();
            return json.readTree(result);
        } catch (JsonProcessingException malformed) { throw unavailable(); }
    }

    private Instant validate(State state) {
        var expiry = jdbc.query("""
                SELECT least(s.idle_expires_at,s.absolute_expires_at),
                    EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key='iam:account:ver:'||s.account_id)
                FROM iam_sso_session s JOIN iam_account a USING(account_id)
                WHERE s.session_hash=? AND s.account_id=? AND s.authn_seq=? AND s.authn_seq>0
                  AND s.revoked_at IS NULL AND s.authentication_method IN ('PASSWORD','SMS_CODE')
                  AND a.account_type='PERSONAL' AND a.status='ACTIVE' AND a.account_token_version=s.account_token_version
                """, rs -> {
            if (!rs.next()) throw expired();
            if (rs.getBoolean(2)) throw unavailable();
            return rs.getTimestamp(1).toInstant();
        },state.ssoHash(),state.account(),state.sequence());
        if (!clock.instant().isBefore(expiry)) throw expired();
        if (state.selected()!=null) checkSelection(state);
        return expiry;
    }

    // 只有锁内复核本次写操作时，才允许其自身的保护标记。Redis 与数据库必须指向同一操作。
    private boolean ownsBlock(String key, String cached) {
        try {
            var marker = json.readTree(cached);
            if (marker == null || marker.size()!=2 || !"BLOCKED".equals(marker.path("status").textValue())) return false;
            return Boolean.TRUE.equals(jdbc.queryForObject("""
                    SELECT EXISTS (SELECT FROM iam_auth_state_guard
                      WHERE state_key=? AND NOT recovering AND operation_id::text=?
                        AND operation_id::text=current_setting('iam.current_guard',true))
                    """, Boolean.class, key, marker.path("operationId").textValue()));
        } catch (JsonProcessingException invalid) {
            return false;
        }
    }

    private void checkSelection(State state) {
        Selection s = state.selected();
        String key = AuthStateKey.authorization(s.tenant(),s.member(),IAM).value();
        String cached = redis.opsForValue().get(key);
        boolean numeric = cached != null && cached.matches("[1-9][0-9]{0,15}");
        if (cached != null && !numeric && !ownsBlock(key, cached)) throw unavailable();
        jdbc.query("""
                SELECT z.authz_version,z.reauth_floor,
                  EXISTS(SELECT FROM iam_auth_state_guard WHERE state_key IN (?, ?, ?, ?)
                         AND operation_id::text IS DISTINCT FROM current_setting('iam.current_guard',true)),
                  EXISTS(SELECT FROM iam_member_grant g JOIN iam_access_role r ON r.tenant_id=g.tenant_id AND r.id=g.role_id
                    JOIN iam_role_domain d ON d.tenant_id=g.tenant_id AND d.role_id=g.role_id AND d.product_id=g.product_id
                    WHERE d.scope_type<>'SELF' AND g.tenant_id=m.tenant_id AND g.membership_id=m.id AND g.id=? AND g.role_id=?
                      AND g.product_id=z.product_id AND g.revoked_at IS NULL AND r.status='ACTIVE')
                FROM iam_account_tenant m JOIN iam_tenant t USING(tenant_id)
                JOIN iam_authz_state z ON z.tenant_id=m.tenant_id AND z.membership_id=m.id AND z.product_id=?
                WHERE m.tenant_id=? AND m.id=? AND m.account_id=? AND m.status='ACTIVE' AND t.status='ACTIVE'
                """, rs -> {
            if (!rs.next()) throw expired();
            if (rs.getBoolean(3)) throw unavailable();
            if (rs.getLong(1)!=s.version() || state.sequence()<=rs.getLong(2) || !rs.getBoolean(4)
                    || numeric && Long.parseLong(cached)>s.version())
                throw new BusinessException(ErrorCode.REAUTH_REQUIRED);
            return true;
        }, key, "iam:tenant:"+s.tenant(), AuthStateKey.membership(state.account(),s.tenant(),s.member()).value(),
                AuthStateKey.org(s.tenant()).value(),s.grant(),s.role(),IAM,s.tenant(),s.member(),state.account());
    }
}
