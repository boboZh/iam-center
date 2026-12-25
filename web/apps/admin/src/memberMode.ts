// 阶段 8 切换前，成员添加与个人账号密码恢复沿用同一构建开关。
export const invitationMode = import.meta.env.DEV || import.meta.env.MODE === 'invitation'
