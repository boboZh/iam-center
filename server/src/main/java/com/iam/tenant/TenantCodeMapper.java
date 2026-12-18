package com.iam.tenant;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

@Mapper
interface TenantCodeMapper {
    // 同一事务内预查和复查之间可能有其他写入，不能复用会话缓存。
    @Options(useCache = false, flushCache = Options.FlushCachePolicy.TRUE)
    @Select("""
            SELECT NOT EXISTS (SELECT 1 FROM iam_tenant WHERE tenant_code = #{code})
               AND NOT EXISTS (SELECT 1 FROM iam_account WHERE username = #{username})
            """)
    boolean isAvailable(@Param("code") String code, @Param("username") String username);
}
