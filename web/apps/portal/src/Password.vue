<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { loadContext, PortalError, useRetryAfter, type PasswordContext } from './context'
import { message, post, rateLimitMessage } from './api'
import { passwordError, policies } from './password'

const context = ref<PasswordContext>()
const current = ref('')
const replacement = ref('')
const confirmation = ref('')
const error = ref('')
const busy = ref(false)
const { remaining, backOff } = useRetryAfter()
const done = ref(false)
const restart = ref('')

function restartLogin() {
  if (restart.value) window.location.replace(restart.value)
}

onMounted(async () => {
  try {
    context.value = await loadContext('password')
  } catch (failure) {
    error.value = failure instanceof PortalError && failure.code === 'FORBIDDEN_ADMIN_SCOPE'
      ? '超级管理员密码须由数据库运维人员维护。' : message(failure)
  }
})

async function submit() {
  const session = context.value
  if (!session || busy.value || remaining.value) return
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
    await post('change-password', session.csrf, { old_password: current.value, new_password: replacement.value })
    // 204 后 Cookie 已清除。只在本次强制改密时保留原授权请求，不能沿用已撤销的 SSO。
    if (session.next === 'CHANGE_PASSWORD') restart.value = session.authorize
    context.value = undefined
    done.value = true
  } catch (failure) {
    if (failure instanceof PortalError && failure.code === 'INVALID_CREDENTIALS') {
      error.value = '当前密码不正确或登录请求已过期，请核对后重试。'
    } else if (!backOff(failure)) error.value = message(failure)
  } finally {
    current.value = replacement.value = confirmation.value = ''
    busy.value = false
  }
}
</script>

<template>
  <template v-if="done">
    <h1>密码已修改</h1>
    <p role="status">所有设备上的登录会话均已失效。请{{ restart ? '' : '返回原应用' }}使用新密码重新登录。</p>
    <button v-if="restart" @click="restartLogin">重新登录</button>
  </template>
  <template v-else-if="context">
    <h1>{{ context.next === 'CHANGE_PASSWORD' ? '请先修改密码' : '修改密码' }}</h1>
    <p>修改成功后，所有设备都需要重新登录。</p>
    <form @submit.prevent="submit">
      <label>当前密码<input v-model="current" type="password" autocomplete="current-password" required /></label>
      <label>新密码<input v-model="replacement" type="password" autocomplete="new-password" aria-describedby="rules" required /></label>
      <p id="rules" class="hint">{{ policies[context.account_type].min }}～32 位。仅限大写字母、小写字母、数字和符号
        <code>!@#$%^&amp;*()-_=+</code>，至少包含 {{ policies[context.account_type].categories }} 类。</p>
      <label>确认新密码<input v-model="confirmation" type="password" autocomplete="new-password" required /></label>
      <p v-if="remaining" role="status">{{ rateLimitMessage(remaining) }}</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <button :disabled="busy || remaining > 0">{{ busy ? '正在修改…' : '确认修改' }}</button>
    </form>
  </template>
  <template v-else-if="error">
    <h1>无法修改密码</h1>
    <p role="alert">{{ error }}</p>
  </template>
  <p v-else role="status">正在检查登录状态…</p>
</template>
