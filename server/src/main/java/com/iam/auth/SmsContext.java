package com.iam.auth;

import java.util.UUID;

import com.iam.common.BusinessException;
import com.iam.common.ErrorCode;
import com.iam.common.InputNormalizer;

/**
 * 由 Portal 在校验流程后构造。flowHash 使用预会话或本人会话摘要。
 * 首次设密从本人账号取号，接受邀请从已校验的邀请取号和内部 ID。
 */
record SmsContext(SmsPurpose purpose, String phone, String flowHash, UUID invitationId) {
    SmsContext {
        if (purpose == null || flowHash == null || !flowHash.matches("[0-9a-f]{64}")
                || (purpose == SmsPurpose.ACCEPT_INVITATION) != (invitationId != null)) {
            throw new BusinessException(ErrorCode.INVALID_REQUEST);
        }
        phone = InputNormalizer.phone(phone);
    }

    @Override public String toString() { return "SmsContext[REDACTED]"; }
}
