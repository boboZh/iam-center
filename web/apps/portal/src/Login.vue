<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { loadContext, PortalError, useRetryAfter, type Flow } from './context'
import { message, post, proceed, rateLimitMessage } from './api'

const router = useRouter()
const context = ref<Flow>()
const identifier = ref('')
const password = ref('')
const error = ref('')
const busy = ref(false)
const { remaining, backOff } = useRetryAfter()
const labels = { TENANT: '租户管理', PLATFORM: '平台管理', BUSINESS: '业务应用' }

async function initialize() {
  error.value = ''
  try {
    const flow = await loadContext('flow')
    if (flow.next === 'LOGIN') context.value = flow
    else if (flow.next === 'CONFIRM_TENANT') await router.replace('/select-tenant')
    else if (flow.next === 'CHANGE_PASSWORD') await router.replace('/change-password')
    else error.value = '登录步骤已完成。如需再次登录，请从原应用进入。'
  } catch (failure) {
    error.value = message(failure)
  }
}
onMounted(initialize)

async function submit() {
  const flow = context.value
  if (!flow || busy.value || remaining.value) return
  error.value = ''
  const id = identifier.value.trim()
  if (!id || (flow.entry === 'BUSINESS' && !/^[0-9]{11}$/.test(id.replace(/^\+86/, '').replace(/\s/g, '')))) {
    error.value = flow.entry === 'BUSINESS' ? '请输入 11 位手机号。' : '请输入用户名或手机号。'
    return
  }
  busy.value = true
  try {
    const response = await post('login', flow.csrf, { identifier: id, password: password.value })
    context.value = undefined
    await proceed(router, response, (await response.json()).next)
  } catch (failure) {
    if (failure instanceof PortalError && failure.code === 'NO_AVAILABLE_TENANT') {
      await router.replace('/forbidden')
    } else if (context.value && failure instanceof PortalError && failure.code === 'INVALID_CREDENTIALS') {
      try {
        const current = await loadContext('flow')
        if (current.csrf !== flow.csrf || current.next !== 'LOGIN') throw new PortalError('SESSION_REVOKED')
        error.value = '账号或密码不正确，请重新输入。'
      } catch (expired) {
        context.value = undefined
        error.value = message(expired)
      }
    } else if (!context.value || !backOff(failure)) error.value = message(failure)
  } finally {
    password.value = ''
    busy.value = false
  }
}
</script>

<template>
  <template v-if="context">
    <p class="eyebrow">{{ labels[context.entry] }}</p>
    <h1>欢迎登录</h1>
    <p>{{ context.entry === 'BUSINESS' ? '请使用已登记的手机号登录。' : '请使用管理员用户名或本人手机号登录。' }}</p>
    <form @submit.prevent="submit">
      <label>{{ context.entry === 'BUSINESS' ? '手机号' : '用户名或手机号' }}
        <input v-model="identifier" :type="context.entry === 'BUSINESS' ? 'tel' : 'text'"
          :placeholder="context.entry === 'BUSINESS' ? '请输入手机号' : '请输入用户名或手机号'"
          autocomplete="username" required />
      </label>
      <label>密码<input v-model="password" type="password" placeholder="请输入密码" autocomplete="current-password" required /></label>
      <p v-if="remaining" role="status">{{ rateLimitMessage(remaining) }}</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <button :disabled="busy || remaining > 0">{{ busy ? '正在登录…' : '登录' }}</button>
    </form>
  </template>
  <template v-else-if="error">
    <h1>无法继续登录</h1>
    <p role="alert">{{ error }}</p>
    <button @click="initialize">重新检查</button>
  </template>
  <p v-else role="status">正在确认登录请求…</p>
</template>
