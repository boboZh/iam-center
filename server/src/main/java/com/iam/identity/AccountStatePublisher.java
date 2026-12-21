package com.iam.identity;

import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

/** 校验在保护前和提交前各执行一次，变更回调返回同事务登记的会话 Outbox 键。 */
public interface AccountStatePublisher {
    enum Result { PUBLISHED, COMMITTED_PENDING_PUBLICATION }

    Result change(UUID id, Runnable validate, Supplier<List<String>> mutate);
}
