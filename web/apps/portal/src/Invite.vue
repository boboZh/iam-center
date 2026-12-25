<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { message, post } from './api'
import { loadContext, PortalError, type InvitationContext } from './context'
import SmsCode from './SmsCode.vue'

interface Preview {
  tenant_name: string
  phone_masked: string
  product_name: string | null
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
const joined = ref('')
const invalid = '邀请链接已失效、已使用或不完整，请联系管理员获取新链接。'

function invalidate() {
  token.value = ''
  preview.value = undefined
  error.value = invalid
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
    if (!/^[0-9]{3}\*{4}[0-9]{4}$/.test(data.phone_masked) || !Number.isInteger(data.expires_at)
        || typeof data.tenant_name !== 'string' || !data.tenant_name
        || (data.product_name !== null && typeof data.product_name !== 'string')) throw new PortalError()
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
  try {
    const response = await post('invitations/accept', visitor.csrf, {
      invitation_token: token.value, confirm: true, ...(anonymous ? { code: code.value } : {}),
    })
    const result = await response.json()
    if (!['JOINED', 'OPEN_PRODUCT', 'UNAVAILABLE'].includes(result?.next) || !result.tenant_id) throw new PortalError()
    token.value = ''
    if (result.next === 'JOINED') {
      joined.value = '已建立企业成员关系。需要使用产品时，请联系产品管理员开通权限。'
    } else if (result.next === 'UNAVAILABLE' && result.reason === 'PRODUCT_NOT_SUBSCRIBED') {
      joined.value = '企业成员关系已保留。产品或订阅暂不可用，请联系管理员确认后重试。'
    } else {
      joined.value = '企业成员关系已保留。暂时无法进入产品，请联系管理员确认访问权限或产品入口后重试。'
      if (result.next === 'OPEN_PRODUCT') {
        const target = productEntry(result.entry_url, result.invitation_context)
        if (target) {
          joined.value = '正在进入受邀企业的产品…'
          window.location.replace(target)
        }
      }
    }
  } catch (failure) {
    const reason = failure instanceof PortalError ? failure.code : ''
    if (reason === 'RESOURCE_CONFLICT' || (!anonymous && reason === 'INVALID_CREDENTIALS')) invalidate()
    else if (reason === 'INVALID_CREDENTIALS') error.value = '验证码错误或邀请已失效，请核对验证码和邀请链接。'
    else if (reason === 'SESSION_REVOKED') {
      preview.value = undefined
      error.value = '核验会话已过期，请重新查看邀请。'
    } else if (reason === 'ACCESS_DENIED') {
      error.value = anonymous ? '账号或成员暂时不能加入，请联系管理员。'
        : '当前账号与受邀手机号不匹配或无法加入。请切换身份或联系管理员。'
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
    <p role="status">{{ joined }}</p>
    <button @click="$router.replace('/change-password')">账号安全</button>
  </template>
  <template v-else-if="preview && session">
    <h1>加入{{ preview.tenant_name }}</h1>
    <dl>
      <dt>受邀手机号</dt><dd>{{ preview.phone_masked }}</dd>
      <template v-if="preview.product_name"><dt>目标产品</dt><dd>{{ preview.product_name }}</dd></template>
      <dt>有效期至</dt><dd>{{ new Date(preview.expires_at * 1000).toLocaleString() }}</dd>
    </dl>
    <form @submit.prevent="accept">
      <SmsCode v-if="session.next === 'ANONYMOUS'" v-model="code" v-model:sending="sending"
        :csrf="session.csrf" :busy="busy" :request="{ purpose: 'ACCEPT_INVITATION', invitation_token: token }"
        @error="error = $event" />
      <p v-else>将使用当前登录账号确认，请核对受邀手机号。</p>
      <p v-if="error" role="alert">{{ error }}</p>
      <button :disabled="busy || sending">确认加入</button>
      <button v-if="session.next === 'SIGNED_IN'" type="button" class="text-action" :disabled="busy" @click="switchIdentity">
        退出统一登录并切换身份
      </button>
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
</style>
