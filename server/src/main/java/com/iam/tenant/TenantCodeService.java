package com.iam.tenant;

import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import com.fasterxml.jackson.databind.annotation.JsonNaming;
import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;
import org.springframework.stereotype.Service;

@Service
public class TenantCodeService {
    private final TenantCodeMapper mapper;

    public TenantCodeService(TenantCodeMapper mapper) {
        this.mapper = mapper;
    }

    @JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
    public record Availability(String tenantCode, String username, boolean available) {}

    public Availability check(String input) {
        String code = InputNormalizer.tenantCode(input);
        String username = code + "_admin";
        return new Availability(code, username, mapper.isAvailable(code, username));
    }

    /** 创建事务内重新查询。并发写入仍须由调用方处理两个唯一约束冲突。 */
    public Availability requireAvailable(String input) {
        Availability result = check(input);
        if (!result.available()) {
            throw new BusinessException(ErrorCode.RESOURCE_CONFLICT);
        }
        return result;
    }
}
