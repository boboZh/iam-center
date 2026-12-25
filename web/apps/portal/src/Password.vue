<script setup lang="ts">
import SmsCode from './SmsCode.vue'
import { onMounted, ref } from 'vue'
import { loadContext, PortalError, useRetryAfter, type PasswordContext } from './context'
import { message, post, rateLimitMessage } from './api'
import { passwordError, policies } from './password'

const props = defineProps<{ resetCsrf?: string }>()
defineEmits<{ cancel: [] }>()
type Reset = { next: 'RESET_PASSWORD'; account_type: 'PERSONAL'; csrf: string }
const context = ref<PasswordContext | Reset>()
const code = ref('')
const phone = ref('')
const sending = ref(false)
const current = ref('')
const replacement = ref('')
const confirmation = ref('')
const error = ref('')
const busy = ref(false)
const { remaining, backOff } = useRetryAfter()
const done = ref('')
const first = ref(false)
const restart = ref('')

function restartLogin() {
  if (restart.value) window.location.replace(restart.value)
}

onMounted(async () => {
  try {
    context.value = props.resetCsrf
      ? { next: 'RESET_PASSWORD', account_type: 'PERSONAL', csrf: props.resetCsrf }
      : await loadContext('password')
    const session = context.value
    first.value = session.next === 'SELF_PASSWORD' && session.account_type === 'PERSONAL' && !session.password_set
  } catch (failure) {
    error.value = failure instanceof PortalError && failure.code === 'FORBIDDEN_ADMIN_SCOPE'
      ? '超级管理员密码须由数据库运维人员维护。' : message(failure)
  }
})

async function submit() {
  const session = context.value
  if (!session || busy.value || sending.value || remaining.value) return
  error.value = passwordError(session.account_type, replacement.value)
  if (error.value) return
  if (session.next === 'CHANGE_PASSWORD' && current.value === replacement.value) {
    error.value = '请使用与当前密码不同的新密码。'
    return
  }
  if (confirmation.value !== replacement.value) {
    error.value = '两次输入的新密码不一致。'
    return
  }
  busy.value = true
  try {
    if (session.next === 'RESET_PASSWORD') {
      await post('password/reset-by-sms', session.csrf, {
        phone: phone.value, code: code.value, new_password: replacement.value,
      })
    } else if (first.value) {
      await post('password/set', session.csrf, { code: code.value, new_password: replacement.value })
    } else {
      await post('change-password', session.csrf, { old_password: current.value, new_password: replacement.value })
    }
    // 204 后 Cookie 已清除。只在本次强制改密时保留原授权请求，不能沿用已撤销的 SSO。
    if (session.next === 'CHANGE_PASSWORD') restart.value = session.authorize
    context.value = undefined
    done.value = props.resetCsrf ? '密码已重置' : first.value ? '密码已设置' : '密码已修改'
  } catch (failure) {
    if (failure instanceof PortalError && failure.code === 'INVALID_CREDENTIALS') {
      error.value = session.next === 'RESET_PASSWORD'
        ? '验证码无效或无法重置密码。请确认已设置过密码，并使用最新的找回验证码。'
        : first.value ? '验证码错误或已过期，请重新获取。' : '当前密码不正确或登录请求已过期，请核对后重试。'
    } else if (first.value && failure instanceof PortalError && failure.code === 'RESOURCE_CONFLICT') {
      error.value = '密码已设置，请刷新页面后再修改。'
    } else if (!backOff(failure)) error.value = message(failure)
  } finally {
    code.value = current.value = replacement.value = confirmation.value = ''
    busy.value = false
  }
}
</script>

<template>
  <template v-if="done">
    <h1>{{ done }}</h1>
    <p role="status">所有设备上的登录会话均已失效。请{{ restart ? '' : '返回原应用' }}使用新密码重新登录。</p>
    <button v-if="restart" @click="restartLogin">重新登录</button>
  </template>
  <template v-else-if="context">
    <p v-if="context.next === 'SELF_PASSWORD' && context.account_type === 'PERSONAL'" class="eyebrow">
      账号安全 · {{ first ? '未设置密码' : '已设置密码' }}
    </p>
    <h1 v-if="first">首次设置密码</h1>
    <h1 v-else-if="resetCsrf">找回密码</h1>
    <h1 v-else>{{ context.next === 'CHANGE_PASSWORD' ? '请先修改密码' : '修改密码' }}</h1>
    <p><span v-if="first">验证码将发送至本人手机号。</span>操作成功后，所有设备都需要重新登录。</p>
    <form @submit.prevent="submit">
      <template v-if="context.next === 'RESET_PASSWORD'">
        <label>手机号<input v-model="phone" type="tel" autocomplete="username" placeholder="请输入手机号"
          :disabled="busy || sending" @input="code = error = ''" required pattern="\s*(?:\+86\s*)?(?:[0-9]\s*){11}" /></label>
        <SmsCode v-model="code" v-model:sending="sending" :csrf="context.csrf" :busy="busy || !!remaining"
          :request="{ purpose: 'RESET_PASSWORD', phone }" @error="error = $event" />
      </template>
      <SmsCode v-else-if="first" v-model="code" v-model:sending="sending" :csrf="context.csrf" :busy="busy || !!remaining"
        :request="{ purpose: 'SET_PASSWORD' }" @error="error = $event" />
      <label v-else>当前密码<input v-model="current" type="password" autocomplete="current-password" required /></label>
      <label>新密码<input v-model="replacement" type="password" autocomplete="new-password" aria-describedby="rules" required /></label>
      <p id="rules" class="hint">{{ policies[context.account_type].min }}～32 位。仅限大写字母、小写字母、数字和符号
        <code>!@#$%^&amp;*()-_=+</code>，至少包含 {{ policies[context.account_type].categories }} 类。</p>
      <label>确认新密码<input v-model="confirmation" type="password" autocomplete="new-password" required /></label>
      <p v-if="remaining" role="status">{{ rateLimitMessage(remaining) }}</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <button :disabled="busy || sending || remaining > 0">{{ busy ? '正在提交…' : resetCsrf ? '确认重置' : first ? '确认设置' : '确认修改' }}</button>
      <button v-if="resetCsrf" type="button" class="text-action" :disabled="busy || sending" @click="$emit('cancel')">返回登录</button>
    </form>
  </template>
  <template v-else-if="error">
    <h1>无法修改密码</h1>
    <p role="alert">{{ error }}</p>
  </template>
  <p v-else role="status">正在检查登录状态…</p>
</template>
