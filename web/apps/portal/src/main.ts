import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import Portal from './Portal.vue'
import Login from './Login.vue'
import Password from './Password.vue'
import SelectTenant from './SelectTenant.vue'
import Logout from './Logout.vue'
import Notice from './Notice.vue'
import './portal.css'

// Nginx 只在顶层授权导航被拒绝时送达这个文档，立即移除原请求参数。
if (location.pathname === '/oauth2/authorize') history.replaceState(null, '', '/denied')

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', redirect: '/login' },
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
