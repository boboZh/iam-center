package com.iam.common;

import java.sql.SQLException;
import java.util.function.Supplier;

import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.dao.RecoverableDataAccessException;
import org.springframework.dao.TransientDataAccessResourceException;

/** 仅标记授权读取期间的依赖故障。不能包围业务写入、事务提交或提交后的发布。 */
public final class AuthorizationReadFailure extends RuntimeException {
    private AuthorizationReadFailure(DataAccessException cause) {
        super("Authorization state unavailable", cause);
    }

    public static void check(Runnable verification) {
        read(() -> {
            verification.run();
            return null;
        });
    }

    public static <T> T read(Supplier<T> query) {
        try {
            return query.get();
        } catch (DataAccessException failure) {
            if (failure instanceof DataAccessResourceFailureException
                    || failure instanceof TransientDataAccessResourceException
                    || failure instanceof RecoverableDataAccessException
                    || failure instanceof QueryTimeoutException
                    || failure.getMostSpecificCause() instanceof SQLException sql && unavailable(sql.getSQLState())) {
                throw new AuthorizationReadFailure(failure);
            }
            throw failure;
        }
    }

    private static boolean unavailable(String state) {
        if (state == null) {
            return false;
        }
        return switch (state) {
            case "55P03", "57014" -> true; // PostgreSQL 锁等待超时、查询取消或超时
            case "57P01", "57P02", "57P03" -> true; // 关闭、崩溃或暂不接受连接
            default -> state.startsWith("08");
        };
    }
}
