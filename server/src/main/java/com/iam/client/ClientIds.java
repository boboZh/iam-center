package com.iam.client;

import java.util.UUID;

/** OAuth 公开标识，独立于 SAS 注册表主键。 */
public final class ClientIds {
    public static final String ADMIN_WEB = "iam-admin-web";

    private ClientIds() {
    }

    public static boolean isBusiness(String id) {
        return id != null && id.matches("cli_[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}");
    }

    /** 仅供 IAM 登记新业务客户端时调用，后续配置变更沿用已存标识。 */
    public static String newBusinessClientId() {
        return "cli_" + UUID.randomUUID().toString().replace("-", "");
    }
}
