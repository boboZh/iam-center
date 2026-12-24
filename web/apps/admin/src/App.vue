<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { explain, initialize, login, logout, roles, sessionNotice, user, type Entry } from './api'
import Tenants from './Tenants.vue'
import Products from './Products.vue'
import Accounts from './Accounts.vue'
import Members from './Members.vue'
import Clients from './Clients.vue'
import Keys from './Keys.vue'
import Audit from './Audit.vue'
import Operations from './Operations.vue'
import Icon from './Icon.vue'
import logo from '../../portal/src/assets/wordmark.svg'
import guide from '../../portal/src/assets/welcome.png'

const title = import.meta.env.VITE_ADMIN_TITLE || '公共管理平台'
const ready = ref(false)
const busy = ref(false)
const error = ref('')
const ended = ref(false)
const exit = ref<HTMLDialogElement>()
const drawer = ref(false)
const today = new Intl.DateTimeFormat('zh-CN', { month:'long', day:'numeric', weekday:'long' }).format(new Date())
const home = computed(() => '/' + user.value?.entry)
const platformPages = [
  { path:'/platform/tenants', title:'租户管理', icon:'building-2', view:Tenants },
  { path:'/platform/products', title:'产品目录', icon:'boxes', view:Products },
  { path:'/platform/accounts', title:'全局账号', icon:'contact-round', view:Accounts },
  { path:'/platform/clients', title:'OAuth 客户端', icon:'network', view:Clients },
  { path:'/platform/keys', title:'签名密钥', icon:'lock-keyhole', view:Keys },
  { path:'/platform/operations', title:'授权状态运维', icon:'shield-check', view:Operations },
]
const auditPage = { path:'/platform/audit', title:'审计日志', icon:'clipboard-list', view:Audit }
const membersPage = { path:'/tenant/members', title:'成员管理', icon:'users-round', view:Members }
const pages = computed(() => {
  const start = { path: home.value, title: '管理首页', icon: 'layout-dashboard', view: null }
  if (!user.value) return [start]
  if (user.value.entry === 'tenant') return [start, membersPage]
  if (user.value.role === 'PLATFORM_AUDITOR') return [start, auditPage]
  return [start, ...platformPages, auditPage]
})
const page = computed(() => pages.value.find(p => p.path === location.pathname) || pages.value[0])
const scope = computed(() => user.value?.tenant_name || '平台管理')

onMounted(async () => {
  try {
    await initialize()
    if (user.value && location.pathname !== page.value.path) history.replaceState(null, '', home.value)
    ready.value = true
    document.title = (user.value ? page.value.title + ' · ' : '') + title
  } catch (failure) { error.value = explain(failure) }
})
window.addEventListener('pageshow', event => { if (event.persisted) location.reload() })

async function enter(entry: Entry) {
  if (busy.value) return
  busy.value = true
  try { await login(entry) }
  catch (failure) { error.value = explain(failure); busy.value = false }
}
async function leave(all: boolean) {
  if (busy.value) return
  busy.value = true
  try {
    await logout(all)
    if (all) {
      history.replaceState(null, '', '/')
      ended.value = true
    }
  }
  catch (failure) {
    error.value = '未能确认退出结果。' + explain(failure)
    busy.value = false
  }
}
watch(sessionNotice, message => {
  if (!busy.value && !error.value) error.value = message
})
function reload() { location.reload() }
</script>

<template>
  <main v-if="!ready || !user" class="landing">
    <section class="entry">
      <div class="brand"><img :src="logo" alt="青楚">{{ title }}</div>
      <template v-if="ended"><h1>已退出全部设备</h1><p>此账号的所有登录会话均已结束。</p><a href="/">返回管理入口</a></template>
      <div v-else class="intro"><img :src="guide" alt=""><div><h1>选择管理入口</h1>使用用户名或手机号登录</div></div>
      <template v-if="error"><p role="alert">{{ error }}</p><button @click="reload">重新加载</button></template>
      <p v-else-if="!ended && (!ready || busy)" role="status">正在连接统一认证门户…</p>
      <template v-else-if="!ended">
        <button class="choice" :disabled="busy" @click="enter('platform')">
          <Icon name="building-2"/><span>平台管理<small>管理租户、产品与全局账号</small></span>›
        </button>
        <button class="choice" :disabled="busy" @click="enter('tenant')">
          <Icon name="users-round"/><span>租户管理<small>维护本租户成员与管理权限</small></span>›
        </button>
      </template>
    </section>
  </main>
  <div v-else class="workspace" @keydown.esc="drawer=false">
    <button v-if="drawer" class="scrim" aria-label="关闭导航" @click="drawer=false"></button>
    <aside :class="{ open: drawer }">
      <div class="brand"><img :src="logo" alt="青楚">{{ title }}</div>
      <div class="profile"><b>{{ scope.slice(0,1) }}</b><span>{{ scope }}<small>{{ roles[user.role] }}</small></span></div>
      <nav aria-label="管理导航">
        <a v-for="item in pages" :key="item.path" :href="item.path" :aria-current="item === page ? 'page' : undefined">
          <Icon :name="item.icon"/>{{ item.title }}
        </a>
      </nav>
    </aside>
    <main>
      <header>
        <button class="mobile" aria-label="打开导航" @click="drawer=true"><Icon name="menu"/></button>
        <h1>{{ page.title }}</h1><time>{{ today }}</time>
        <button class="identity" :aria-label="'退出登录 · ' + user.display_name" @click="exit?.showModal()"><Icon name="user-round"/><span>{{ user.display_name }}</span><Icon name="log-out"/></button>
      </header>
      <section v-if="page.path === home" class="intro">
        <img :src="guide" alt=""><div><h2>你好，{{ user.display_name }}</h2>
        当前登录身份为{{ roles[user.role] }}，管理范围为{{ scope }}。</div>
      </section>
      <div v-if="page.path === home" class="shortcuts">
        <a v-for="item in pages.slice(1)" :key="item.path" :href="item.path"><Icon :name="item.icon"/>{{ item.title }}<span>›</span></a>
      </div>
      <component v-else :is="page.view"/>
      <dialog ref="exit" aria-label="退出登录">
        <h2>退出登录</h2>
        <p>退出当前会话后，请在统一认证门户确认退出。退出全部设备会结束此账号的所有会话。</p>
        <footer><button @click="exit?.close()">取消</button>
          <button :disabled="busy" @click="leave(false)">退出当前会话</button>
          <button class="danger" :disabled="busy" @click="leave(true)">退出全部设备</button>
        </footer>
      </dialog>
    </main>
  </div>
</template>
