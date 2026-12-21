package com.iam.token;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

import com.iam.common.BusinessException;
import com.iam.identity.AccountStatePublisher;
import com.iam.infrastructure.AuthStateKey;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;

@Component
class GuardedAccountPublisher implements AccountStatePublisher {
    private final AuthStateService states;
    private final OutboxOperations outbox;

    GuardedAccountPublisher(AuthStateService states, OutboxOperations outbox) {
        this.states = states;
        this.outbox = outbox;
    }

    @Override
    public Result change(UUID id, Runnable validate, Supplier<List<String>> mutate) {
        List<String> pending = new ArrayList<>();
        var key = new AuthStateKey("iam:account:ver:" + id);
        var result = states.change(List.of(key), validate, () -> pending.addAll(mutate.get()));
        boolean published = result == AuthStateService.Result.PUBLISHED;
        // 业务已提交。发布失败时留给 Outbox 重试，不能重做角色或状态变更。
        // 多会话已随账号版本变更失效，由后台按批领取，避免在请求中逐条访问数据库和 Redis。
        if (pending.size() > 1) {
            return Result.COMMITTED_PENDING_PUBLICATION;
        }
        if (!pending.isEmpty()) {
            try {
                outbox.retry(pending.getFirst());
            } catch (BusinessException | DataAccessException | TransactionException ex) {
                published = false;
            }
        }
        return published ? Result.PUBLISHED : Result.COMMITTED_PENDING_PUBLICATION;
    }
}
