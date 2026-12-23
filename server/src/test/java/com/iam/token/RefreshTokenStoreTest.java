package com.iam.token;

import java.time.Clock;
import java.time.Duration;

import com.iam.audit.SecurityAudit;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.SessionDigest;
import com.iam.identity.AccountAccessService;
import com.iam.infrastructure.AuthStateTransactions;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.transaction.PlatformTransactionManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

class RefreshTokenStoreTest {
    @Test
    void ownerLookupTimeoutAuditsOneAnonymousFailureWithoutRotating() {
        var jdbc = mock(JdbcTemplate.class);
        var auditJdbc = mock(JdbcTemplate.class);
        var audit = new SecurityAudit(auditJdbc, mock(PlatformTransactionManager.class));
        var transactions = mock(AuthStateTransactions.class);
        var outbox = mock(OutboxOperations.class);
        var access = mock(SessionAccessTokens.class);
        var store = new RefreshTokenStore(jdbc, transactions, outbox, access, Clock.systemUTC(), audit,
                mock(SessionAuthority.class), mock(AccountAccessService.class), Duration.ofDays(7), Duration.ofDays(30));
        var client = mock(RegisteredClient.class);
        when(client.getClientId()).thenReturn("mini");
        when(jdbc.query(anyString(), ArgumentMatchers.<RowMapper<Object>>any(),
                eq(SessionDigest.hash("test-token")), eq("mini"), eq("WECHAT_MINI")))
                .thenThrow(new QueryTimeoutException("owner lookup timeout"));

        var failure = assertThrows(BusinessException.class, () -> store.refreshMini("test-token", client));

        assertThat(failure.code()).isEqualTo(ErrorCode.AUTH_STATE_UNAVAILABLE);
        verify(auditJdbc).update(contains("INSERT INTO iam_audit_log"), anyString(), isNull(), isNull(), isNull(),
                eq("REFRESH"), eq("iam_refresh_token"), eq("FAILURE"), isNull(), eq("UNKNOWN"),
                eq("AUTH_STATE_UNAVAILABLE"));
        verifyNoMoreInteractions(auditJdbc);
        verifyNoInteractions(transactions, access, outbox);
    }
}
