<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { message, post } from './api'
import { loadContext, PortalError, type InvitationContext } from './context'
import SmsCode from './SmsCode.vue'

interface Product { product_code: string; product_name: string }
interface Entry extends Product { url?: string; notice: string }
interface Preview {
  tenant_name: string
  phone_masked: string
  identity_status: 'ANONYMOUS' | 'MATCH' | 'MISMATCH' | 'NO_PHONE' | 'MEMBER_DISABLED'
  current_phone_masked?: string
  products: (Product & { available: boolean })[]
  expires_at: number
}

const props = defineProps<{ takeInvitation: () => string }>()
const token = ref(props.takeInvitation())
const session = ref<InvitationContext>()
const preview = ref<Preview>()
const code = ref('')
const busy = ref(false)
const sending = ref(false)
const error = ref('')
const joined = ref(false)
const entries = ref<Entry[]>([])
let expiry: number | undefined
onUnmounted(() => window.clearTimeout(expiry))
const invalid = '邀请链接已失效、已使用或不完整，请联系管理员获取新链接。'

function invalidate() {
  token.value = ''
  preview.value = undefined
  error.value = invalid
}

function validIdentity(data: Preview, session: InvitationContext) {
  if (session.next === 'ANONYMOUS') return data.identity_status === 'ANONYMOUS'
  if (data.identity_status === 'MISMATCH') {
    return typeof data.current_phone_masked === 'string' && /^[0-9]{3}\*{4}[0-9]{4}$/.test(data.current_phone_masked)
  }
  return ['MATCH', 'NO_PHONE', 'MEMBER_DISABLED'].includes(data.identity_status)
}

async function initialize() {
  if (!token.value) return invalidate()
  preview.value = undefined
  error.value = ''
  busy.value = true
  try {
    session.value = await loadContext('invitation')
    const response = await post('invitations/preview', session.value.csrf, { invitation_token: token.value })
    const data = await response.json()
    if (!validIdentity(data, session.value) || !/^[0-9]{3}\*{4}[0-9]{4}$/.test(data.phone_masked) || !Number.isInteger(data.expires_at)
        || typeof data.tenant_name !== 'string' || !data.tenant_name
        || !Array.isArray(data.products) || !data.products.every((item: Partial<Product> & { available?: boolean }) =>
          typeof item?.product_name === 'string' && item.product_name && typeof item.product_code === 'string'
          && item.product_code && typeof item.available === 'boolean')) throw new PortalError()
    preview.value = data
  } catch (failure) {
    if (failure instanceof PortalError && failure.code === 'INVALID_CREDENTIALS') invalidate()
    else error.value = message(failure)
  } finally {
    busy.value = false
  }
}
onMounted(initialize)

async function switchIdentity() {
  if (busy.value || session.value?.next !== 'SIGNED_IN') return
  busy.value = true
  try {
    await post('logout', session.value.csrf)
    await initialize()
  } catch (failure) {
    error.value = message(failure)
  } finally {
    busy.value = false
  }
}

function productEntry(entry: unknown, context: unknown) {
  if (typeof entry !== 'string' || !/^https:\/\/[^?#@\s\\]+$/.test(entry)
      || typeof context !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(context)) return
  try {
    const url = new URL(entry)
    return url.href + '#invitation_context=' + context
  } catch {
    return undefined
  }
}

async function accept() {
  const visitor = session.value
  if (busy.value || sending.value || !visitor || !preview.value || !token.value) return
  busy.value = true
  error.value = ''
  const anonymous = visitor.next === 'ANONYMOUS'
  if (!anonymous && preview.value.identity_status !== 'MATCH') return
  try {
    const response = await post('invitations/accept', visitor.csrf, {
      invitation_token: token.value, confirm: true, ...(anonymous ? { code: code.value } : {}),
    })
    const result = await response.json()
    if (result?.next !== 'JOINED' || !result.tenant_id) throw new PortalError()
    token.value = ''
    joined.value = true
    const products = Array.isArray(result.products) ? result.products : []
    entries.value = preview.value.products.map(({ product_code, product_name }) => {
      const item = products.find((p: Product) => p?.product_code === product_code)
      const url = item?.next === 'OPEN_PRODUCT' ? productEntry(item.entry_url, item.invitation_context) : undefined
      const notice = item?.reason === 'PRODUCT_NOT_SUBSCRIBED' ? '产品或订阅暂不可用' : '入口暂不可用，请联系管理员'
      return { product_code, product_name, url, notice }
    })
    expiry = window.setTimeout(() => {
      for (const entry of entries.value) {
        if (entry.url) {
          entry.url = undefined
          entry.notice = '快捷入口已过期'
        }
      }
    }, 5 * 60 * 1000)
  } catch (failure) {
    const reason = failure instanceof PortalError ? failure.code : ''
    if (reason === 'RESOURCE_CONFLICT' || (!anonymous && reason === 'INVALID_CREDENTIALS')) invalidate()
    else if (reason === 'INVALID_CREDENTIALS') error.value = '验证码错误或邀请已失效，请核对验证码和邀请链接。'
    else if (reason === 'SESSION_REVOKED') {
      preview.value = undefined
      error.value = '核验会话已过期，请重新查看邀请。'
    } else if (reason === 'ACCESS_DENIED') {
      error.value = '账号或成员暂时不能加入，请联系管理员。'
    } else error.value = message(failure)
  } finally {
    code.value = ''
    busy.value = false
  }
}
</script>

<template>
  <p class="eyebrow">企业邀请</p>
  <template v-if="joined">
    <h1>已加入{{ preview?.tenant_name }}</h1>
    <template v-if="entries.length">
      <p v-if="entries.some(item => item.url)" role="status">请选择要进入的产品。每个快捷入口 5 分钟内可使用一次。</p>
      <p v-else role="status">企业成员关系已保留。这里已没有可用的快捷入口。</p>
      <ul aria-label="产品入口">
        <li v-for="item in entries" :key="item.product_code">
          <a v-if="item.url" :href="item.url" target="_blank" rel="noopener noreferrer"
            @click="item.notice = '已打开'; item.url = undefined">
            <span>{{ item.product_name }}<small>{{ item.product_code }}</small></span>
            <strong>进入 ↗</strong>
          </a>
          <div v-else>
            <span>{{ item.product_name }}<small>{{ item.product_code }}</small></span>
            <small>{{ item.notice }}</small>
          </div>
        </li>
      </ul>
    </template>
    <p v-else role="status">已建立企业成员关系。需要使用产品时，请联系产品管理员开通权限。</p>
    <button :class="{ 'text-action': entries.length }" @click="$router.replace('/change-password')">账号安全</button>
  </template>
  <template v-else-if="preview && session">
    <h1>加入{{ preview.tenant_name }}</h1>
    <dl>
      <dt>受邀手机号</dt><dd>{{ preview.phone_masked }}</dd>
      <template v-if="preview.products.length">
        <dt>受邀产品</dt>
        <dd>
          <div v-for="item in preview.products" :key="item.product_code">
            {{ item.product_name }} · {{ item.product_code }}
            <small v-if="!item.available">入口暂不可用</small>
          </div>
        </dd>
      </template>
      <dt>有效期至</dt><dd>{{ new Date(preview.expires_at * 1000).toLocaleString() }}</dd>
    </dl>
    <p v-if="preview.products.length" class="hint">加入后自动获得以上产品的基础访问资格，可自行选择进入。</p>
    <p v-if="preview.identity_status === 'MEMBER_DISABLED'" role="alert">当前账号在该企业的成员资格已停用，请联系企业管理员。</p>
    <template v-else-if="preview.identity_status === 'MISMATCH' || preview.identity_status === 'NO_PHONE'">
      <p v-if="preview.identity_status === 'MISMATCH'" role="alert">当前浏览器已登录账号 {{ preview.current_phone_masked }}，与受邀手机号 {{ preview.phone_masked }} 不一致。</p>
      <p v-else role="alert">当前浏览器已登录的账号未绑定手机号，请使用受邀手机号验证加入。</p>
      <p v-if="error" role="alert">{{ error }}</p>
      <button type="button" :disabled="busy" @click="switchIdentity">退出当前账号，以受邀手机号验证加入</button>
    </template>
    <form v-else @submit.prevent="accept">
      <SmsCode v-if="session.next === 'ANONYMOUS'" v-model="code" v-model:sending="sending"
        :csrf="session.csrf" :busy="busy" :request="{ purpose: 'ACCEPT_INVITATION', invitation_token: token }"
        @error="error = $event" />
      <p v-else>当前登录账号与受邀手机号一致。</p>
      <p v-if="error" role="alert">{{ error }}</p>
      <button :disabled="busy || sending">确认加入</button>
    </form>
  </template>
  <template v-else-if="error">
    <h1>无法查看邀请</h1>
    <p role="alert">{{ error }}</p>
    <button v-if="token" :disabled="busy" @click="initialize">重新查看邀请</button>
  </template>
  <p v-else role="status">正在核对邀请…</p>
</template>

<style scoped>
dl { display: grid; grid-template-columns: auto 1fr; gap: 12px 16px; background: #f2f7f5; padding: 16px; border-radius: 12px; }
dt { color: #526b67; }
dd { margin: 0; font-weight: 500; }
dd div + div { margin-top: 8px; }
small { display: block; color: #526b67; font-weight: 400; }
ul { list-style: none; padding: 0; display: grid; gap: 10px; margin: 20px 0; }
li a, li div { display: flex; align-items: center; justify-content: space-between; gap: 12px;
  padding: 12px 16px; border-radius: 12px; background: #f2f6f5; font-weight: 600; }
li a { color: #103d37; background: #ebfbf8; border: 1px solid #99d5c6; text-decoration: none; }
li a:hover { background: #d9f5ed; }
li strong { color: #006e61; white-space: nowrap; }
li div > small { text-align: right; }
</style>
