package com.iam.identity;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.AuthorizationReadFailure;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import com.iam.common.LogSanitizer;
import com.iam.identity.AccountAccessService.Operator;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AccountService {
    // 仅用于账号管理查询。没有平台角色的普通账号也必须可见。
    private static final String MANAGEABLE = "platform_role IS DISTINCT FROM 'PLATFORM_SUPER_ADMIN'";
    private static final String COLUMNS = """
            account_id, username, phone, display_name, account_type, platform_role, status, must_change_password
            """;
    private static final RowMapper<Account> ACCOUNT = (row, index) -> {
        String phone = row.getString("phone");
        return new Account(row.getObject("account_id", UUID.class), row.getString("username"),
                phone == null ? null : LogSanitizer.maskPhone(phone), row.getString("display_name"),
                row.getString("account_type"), row.getString("platform_role"), row.getString("status"),
                row.getBoolean("must_change_password"));
    };

    private final JdbcTemplate jdbc;
    private final AccountPasswordEncoder encoder;
    private final AccountAccessService access;

    public AccountService(JdbcTemplate jdbc, AccountPasswordEncoder encoder, AccountAccessService access) {
        this.jdbc = jdbc;
        this.encoder = encoder;
        this.access = access;
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Account(UUID accountId, String username, String phoneMasked, String displayName,
                          String accountType, String platformRole, String status, boolean mustChangePassword) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Created(Account account, String initialPassword) {
        @Override
        public String toString() {
            return "Created[accountId=" + account.accountId() + "]";
        }
    }
    public record Page(List<Account> items, long page, int size, long total) {}
    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Identity(UUID id, String provider, String appId, long createdAt) {}

    /** 调用方已核验手机号，在建立成员关系的同一事务内创建或复用个人账号。 */
    @Transactional(propagation = Propagation.MANDATORY)
    public Account personalForMembership(String phone) {
        String normalized = InputNormalizer.phone(phone);
        lockPersonalPhone(normalized);
        // 复用时不更新账号。共享锁保证调用方完成成员写入前账号不会被并发停用。
        Account account = insertPersonal(normalized, null).orElseGet(() -> jdbc.query(
                "SELECT " + COLUMNS + " FROM iam_account WHERE phone=? AND account_type='PERSONAL' FOR SHARE",
                ACCOUNT, normalized).stream().findFirst()
                .orElseThrow(() -> new BusinessException(ErrorCode.RESOURCE_CONFLICT)));
        if (!"ACTIVE".equals(account.status())) throw new BusinessException(ErrorCode.ACCESS_DENIED);
        return account;
    }

    /** 仅供阶段 8 下线前的旧添加成员接口使用。并发未胜出时不返回初始凭证。 */
    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<Created> tryCreateForLegacyMembership(String phone) {
        String normalized = InputNormalizer.phone(phone);
        String password = AccountPasswordPolicy.PERSONAL.generate();
        String hash = encoder.encode(AccountPasswordPolicy.PERSONAL, password);
        lockPersonalPhone(normalized);
        return insertPersonal(normalized, hash).map(account -> new Created(account, password));
    }

    // 在取得账号行锁前按标准化手机号串行，事务结束自动释放。
    private void lockPersonalPhone(String normalized) {
        jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended('iam:personal:phone:' || ?, 0))",
                row -> {}, normalized);
    }

    private Optional<Account> insertPersonal(String phone, String hash) {
        return jdbc.query("""
                INSERT INTO iam_account(phone, display_name, password_hash, account_type)
                VALUES (?, ?, ?, 'PERSONAL') ON CONFLICT (phone) DO NOTHING RETURNING
                """ + COLUMNS, ACCOUNT, phone, LogSanitizer.maskPhone(phone), hash).stream().findFirst();
    }

    public Account get(UUID id) {
        return jdbc.query("SELECT " + COLUMNS + " FROM iam_account WHERE account_id=? AND " + MANAGEABLE, ACCOUNT, id)
                .stream().findFirst().orElseThrow(() -> new BusinessException(ErrorCode.NOT_FOUND));
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Page list(long page, int size, String keyword) {
        if (page < 1 || page > 9_007_199_254_740_991L || size < 1 || size > 100) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        String term = keyword == null ? "" : requiredText(keyword).strip();
        String filter = """
                FROM iam_account WHERE %s AND (strpos(lower(display_name), lower(?)) > 0
                    OR strpos(username, lower(?)) > 0 OR phone = ? OR right(phone, 4) = ?)
                """.formatted(MANAGEABLE);
        long total = jdbc.queryForObject("SELECT count(*) " + filter, Long.class, term, term, term, term);
        List<Account> items = jdbc.query("SELECT " + COLUMNS + filter
                + " ORDER BY created_at DESC, account_id LIMIT ? OFFSET ?", ACCOUNT,
                term, term, term, term, size, (page - 1) * size);
        return new Page(items, page, size, total);
    }

    // 持有账号行锁，直到资料或绑定写入完成。
    private void lockEditableAccount(Operator operator, UUID id) {
        access.lockOperator(operator, id);
        String role = AuthorizationReadFailure.read(() -> jdbc.query(
                "SELECT platform_role FROM iam_account WHERE account_id=? FOR UPDATE", rows -> {
                    if (!rows.next()) {
                        throw new BusinessException(ErrorCode.NOT_FOUND);
                    }
                    return rows.getString("platform_role");
                }, id));
        AccountAccessService.requireEditable(role);
    }

    @Transactional
    public void rename(Operator operator, UUID id, String displayName) {
        lockEditableAccount(operator, id);
        if (jdbc.update("UPDATE iam_account SET display_name=?, updated_at=now() WHERE account_id=?",
                requiredText(displayName), id) == 0) {
            throw new BusinessException(ErrorCode.NOT_FOUND);
        }
    }

    public List<Identity> identities(UUID accountId) {
        return jdbc.query("""
                SELECT i.id, i.provider, i.app_id, i.created_at FROM iam_external_identity i
                JOIN iam_account a USING (account_id)
                WHERE account_id=? AND %s ORDER BY i.created_at, i.id
                """.formatted(MANAGEABLE), (row, index) -> new Identity(row.getObject("id", UUID.class), row.getString("provider"),
                row.getString("app_id"), row.getTimestamp("created_at").toInstant().getEpochSecond()), accountId);
    }

    @Transactional
    public void unbind(Operator operator, UUID accountId, UUID identityId) {
        lockEditableAccount(operator, accountId);
        if (jdbc.update("DELETE FROM iam_external_identity WHERE account_id=? AND id=?", accountId, identityId) == 0) {
            throw new BusinessException(ErrorCode.NOT_FOUND);
        }
    }

    private static String requiredText(String value) {
        if (value == null || value.indexOf(0) >= 0 || value.matches("(?U)\\s*")) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        return value;
    }
}
