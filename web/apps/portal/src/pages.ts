export const pages = [
  { path: '/login', name: '统一登录', description: '业务用户使用手机号登录，管理员也可使用用户名。' },
  { path: '/change-password', name: '修改密码', description: '用于本人自助改密和管理员登录时的强制改密。' },
  { path: '/select-tenant', name: '选择租户', description: '用于管理入口选择租户。业务登录时系统会自动进入可用租户。' },
  { path: '/oauth/callback', name: '授权回跳', description: '此页仅预留授权回跳入口，尚未接入授权流程。' },
]
