package com.iam.common;

import java.util.UUID;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/** 成功直接返回业务 DTO、数组或 204。只有未绑定响应携带一次性凭证。 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiError(String code, String message, @JsonProperty("request_id") UUID requestId,
                       @JsonProperty("binding_ticket") String bindingTicket,
                       @JsonProperty("expires_in") Integer expiresIn) {

    static ApiError of(BusinessException failure, UUID requestId) {
        ErrorCode code = failure.code();
        return new ApiError(code.name(), failure.displayMessage(), requestId, failure.bindingTicket(),
                code == ErrorCode.UNBOUND_EXTERNAL_IDENTITY ? 300 : null);
    }

    @Override
    public String toString() {
        return "ApiError[code=" + code + ", requestId=" + requestId + "]";
    }
}
