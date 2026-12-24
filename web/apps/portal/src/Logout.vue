<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { loadContext, PortalError } from './context'
import { message, post } from './api'

const status = ref<'loading' | 'ready' | 'sending' | 'done' | 'absent' | 'failed'>('loading')
const error = ref('')
let csrf = ''

async function initialize() {
  status.value = 'loading'
  try {
    csrf = (await loadContext('logout')).csrf
    status.value = 'ready'
  } catch (failure) {
    if (failure instanceof PortalError && ['INVALID_CREDENTIALS', 'SESSION_REVOKED'].includes(failure.code)) {
      status.value = 'absent'
    } else {
      error.value = message(failure)
      status.value = 'failed'
    }
  }
}
onMounted(initialize)

// 任意站点都可能发起顶层导航。由用户确认后再提交，不根据查询参数退出或回跳。
async function logout() {
  if (status.value !== 'ready') return
  status.value = 'sending'
  try {
    await post('logout', csrf)
    status.value = 'done'
  } catch (failure) {
    status.value = 'failed'
    error.value = message(failure)
  } finally {
    csrf = ''
  }
}
</script>

<template>
  <template v-if="status === 'done'">
    <h1>已退出统一登录</h1>
    <p role="status">本浏览器的统一登录会话已结束，可以关闭此页。</p>
  </template>
  <template v-else-if="status === 'absent'">
    <h1>当前未登录</h1>
    <p>本浏览器没有有效的统一登录会话，可以关闭此页。</p>
  </template>
  <template v-else-if="status === 'failed'">
    <h1>无法确认退出状态</h1>
    <p role="alert">{{ error }}</p>
    <button @click="initialize">重新检查</button>
  </template>
  <p v-else-if="status === 'loading'" role="status">正在检查登录状态…</p>
  <template v-else>
    <h1>退出统一登录</h1>
    <p>确认后，本浏览器将不再自动登录。其他应用中已登录的会话不受影响。</p>
    <button :disabled="status === 'sending'" @click="logout">{{ status === 'sending' ? '正在退出…' : '确认退出' }}</button>
  </template>
</template>
