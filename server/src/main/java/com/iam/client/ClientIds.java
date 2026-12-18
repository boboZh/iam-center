package com.iam.client;

import java.util.UUID;

/** OAuth 公开标识，独立于 SAS 注册表主键。 */
public final class ClientIds {
    public static final String ADMIN_WEB = "iam-admin-web";

    private ClientIds() {
    }

    /** 仅供 IAM 登记新业务客户端时调用，后续配置变更沿用已存标识。 */
    public static String newBusinessClientId() {
        return "cli_" + UUID.randomUUID().toString().replace("-", "");
    }
}
