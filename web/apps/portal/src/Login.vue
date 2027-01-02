<script setup lang="ts">
import SmsCode from './SmsCode.vue'
import Password from './Password.vue'
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { loadContext, PortalError, useRetryAfter, type Flow } from './context'
import { message, post, proceed, rateLimitMessage } from './api'

const router = useRouter()
const context = ref<Flow>()
const identifier = ref('')
const password = ref('')
const error = ref('')
const busy = ref(false)
const recovering = ref(false)
const code = ref('')
const sending = ref(false)
const byPassword = ref(false)
const business = computed(() => context.value?.entry === 'BUSINESS')
const sms = computed(() => business.value && !byPassword.value)

function switchMethod(passwordMode: boolean) {
  byPassword.value = passwordMode
  code.value = password.value = error.value = ''
}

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
  if (!flow || busy.value || sending.value || remaining.value) return
  error.value = ''
  const id = identifier.value.trim()
  if (!id || (flow.entry === 'BUSINESS' && !/^[0-9]{11}$/.test(id.replace(/^\+86/, '').replace(/\s/g, '')))) {
    error.value = flow.entry === 'BUSINESS' ? '请输入 11 位手机号。' : '请输入用户名。'
    return
  }
  busy.value = true
  try {
    const response = sms.value
      ? await post('login/sms', flow.csrf, { phone: id, code: code.value })
      : await post('login', flow.csrf, { identifier: id, password: password.value })
    context.value = undefined
    await proceed(router, response, (await response.json()).next)
  } catch (failure) {
    if (failure instanceof PortalError && failure.code === 'NO_AVAILABLE_TENANT') {
      await router.replace('/forbidden')
    } else if (context.value && failure instanceof PortalError && failure.code === 'INVALID_CREDENTIALS') {
      try {
        const current = await loadContext('flow')
        if (current.csrf !== flow.csrf || current.next !== 'LOGIN') throw new PortalError('SESSION_REVOKED')
        error.value = sms.value ? '验证码错误或已失效，请重新获取。' : '账号或密码不正确，请重新输入。'
      } catch (expired) {
        context.value = undefined
        error.value = message(expired)
      }
    } else if (sms.value && failure instanceof PortalError && failure.code === 'ACCESS_DENIED') {
      error.value = '暂时无法登录。如尚未加入企业，请联系管理员获取邀请。'
    } else if (sms.value && failure instanceof PortalError && failure.code === 'AUTH_STATE_UNAVAILABLE') {
      error.value = '短信登录暂不可用，已设置密码的用户可切换为密码登录。'
    } else if (!context.value || !backOff(failure)) error.value = message(failure)
  } finally {
    password.value = code.value = ''
    busy.value = false
  }
}
</script>

<template>
  <Password v-if="context && business && recovering" :reset-csrf="context.csrf" @cancel="recovering = false" />
  <template v-else-if="context">
    <p class="eyebrow">{{ labels[context.entry] }}</p>
    <h1>欢迎登录</h1>
    <p>{{ context.entry === 'BUSINESS' ? '请使用已登记的手机号登录。' : '请使用专用管理员用户名登录。' }}</p>
    <div v-if="business" class="methods" role="group" aria-label="登录方式">
      <button :aria-pressed="sms" :disabled="busy || sending" @click="switchMethod(false)">验证码登录</button>
      <button :aria-pressed="!sms" :disabled="busy || sending" @click="switchMethod(true)">密码登录</button>
    </div>
    <form @submit.prevent="submit">
      <label>{{ context.entry === 'BUSINESS' ? '手机号' : '用户名' }}
        <input v-model="identifier" :disabled="busy || sending" @input="code = error = ''" :type="context.entry === 'BUSINESS' ? 'tel' : 'text'"
          :placeholder="context.entry === 'BUSINESS' ? '请输入手机号' : '请输入用户名'"
          autocomplete="username" required />
      </label>
      <SmsCode v-if="business" v-show="sms" v-model="code" v-model:sending="sending"
        :active="sms" :csrf="context.csrf" :busy="busy || !!remaining"
        :request="{ purpose: 'LOGIN', phone: identifier }" @error="error = $event" />
      <label v-if="!sms">密码<input v-model="password" type="password" placeholder="请输入密码" autocomplete="current-password" required /></label>
      <p v-if="remaining" role="status">{{ rateLimitMessage(remaining) }}</p>
      <p v-else-if="error" role="alert">{{ error }}</p>
      <button :disabled="busy || sending || remaining > 0">{{ busy ? '正在登录…' : '登录' }}</button>
      <button v-if="business && !sms" class="text-action" type="button" :disabled="busy || sending"
        @click="switchMethod(true); recovering = true">忘记密码？</button>
    </form>
  </template>
  <template v-else-if="error">
    <h1>无法继续登录</h1>
    <p role="alert">{{ error }}</p>
    <button @click="initialize">重新检查</button>
    <p><a href="/workspace">进入受委派工作区</a></p>
  </template>
  <p v-else role="status">正在确认登录请求…</p>
</template>
