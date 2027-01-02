// 独立工作区只装载管理界面样式，不初始化 OAuth 登录流程。
if (location.pathname === '/workspace') {
  void import('./workspace')
} else {
  void import('./portal')
}
