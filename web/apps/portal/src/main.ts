import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import Portal from './Portal.vue'
import Invite from './Invite.vue'
import Login from './Login.vue'
import Password from './Password.vue'
import SelectTenant from './SelectTenant.vue'
import Logout from './Logout.vue'
import Notice from './Notice.vue'
import './portal.css'

// Nginx 只在顶层授权导航被拒绝时送达这个文档，立即移除原请求参数。
if (location.pathname === '/oauth2/authorize') history.replaceState(null, '', '/denied')

// 在路由初始化前清除邀请片段，仅交给当前页面一次。
let invitation = ''
if (location.pathname === '/invite') {
  const params = new URLSearchParams(location.hash.slice(1))
  history.replaceState(null, '', '/invite')
  if (params.size === 1) invitation = params.get('invitation_token') || ''
}
// 在同一标签页再次粘贴邀请时，浏览器可能只更新片段。重新初始化以隔离上一次邀请。
window.addEventListener('hashchange', () => {
  if (location.pathname === '/invite' && location.hash) location.reload()
})
function takeInvitation() {
  const value = invitation
  invitation = ''
  return value
}

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', redirect: '/login' },
    { path: '/invite', component: Invite, props: { takeInvitation } },
    { path: '/login', component: Login },
    { path: '/change-password', component: Password },
    { path: '/select-tenant', component: SelectTenant },
    { path: '/logout', component: Logout },
    { path: '/oauth/callback', component: Notice },
    { path: '/forbidden', component: Notice },
    { path: '/denied', component: Notice },
    { path: '/:pathMatch(.*)*', component: Notice },
  ],
})

// 授权返回后从浏览器历史恢复的旧页面不能沿用原表单或 CSRF。
window.addEventListener('pageshow', event => {
  if (event.persisted) window.location.reload()
})
createApp(Portal).use(router).mount('#app')
