package com.iam.admin;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import org.springframework.jdbc.core.RowMapper;

record AdminPage<T>(List<T> items, long page, int size, long total) {
    static long offset(long page, int size, String keyword) {
        if (page < 1 || page > 9007199254740991L || size < 1 || size > 100
                || keyword != null && (keyword.isEmpty() || keyword.indexOf(0) >= 0)) {
            throw AdminInput.invalid();
        }
        return (page - 1) * size;
    }

    // 总数左连接本页记录。同一快照下，空页也会返回一行总数。
    static <T> AdminPage<T> read(ResultSet rows, long page, int size, RowMapper<T> mapper) throws SQLException {
        rows.next();
        long total = rows.getLong("total");
        var items = new ArrayList<T>();
        do {
            if (rows.getObject("entry_id") != null) {
                items.add(mapper.mapRow(rows, items.size()));
            }
        } while (rows.next());
        return new AdminPage<>(items, page, size, total);
    }
}
