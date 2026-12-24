<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { checkResponse, loadContext, PortalError } from './context'
import { message, post, proceed } from './api'

interface Tenant {
  tenant_id: string
  tenant_name: string
}

const router = useRouter()
const tenants = ref<Tenant[]>([])
const selected = ref('')
const error = ref('')
const busy = ref(false)
let csrf = ''

async function refresh() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  selected.value = ''
  tenants.value = []
  try {
    const flow = await loadContext('flow')
    if (flow.entry !== 'TENANT' || flow.next !== 'CONFIRM_TENANT') throw new PortalError('SESSION_REVOKED')
    const response = await fetch('/api/iam/me', {
      credentials: 'same-origin', mode: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: { Accept: 'application/json' },
    })
    await checkResponse(response, 200)
    const me = await response.json()
    if (me.tenant_id !== null || !Array.isArray(me.tenants) || me.tenants.some((t: Tenant) =>
      typeof t?.tenant_id !== 'string' || !t.tenant_id || typeof t.tenant_name !== 'string' || !t.tenant_name.trim())) {
      throw new PortalError()
    }
    if (!me.tenants.length) throw new PortalError('NO_AVAILABLE_TENANT')
    csrf = flow.csrf
    tenants.value = me.tenants
  } catch (failure) {
    error.value = message(failure)
  } finally {
    busy.value = false
  }
}
onMounted(refresh)

async function confirm() {
  if (busy.value || !tenants.value.some(t => t.tenant_id === selected.value)) return
  busy.value = true
  error.value = ''
  try {
    const response = await post('confirm-tenant', csrf, { tenant_id: selected.value })
    await proceed(router, response, 'CONTINUE')
  } catch (failure) {
    tenants.value = []
    error.value = message(failure)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <p class="eyebrow">租户管理</p>
  <h1>选择租户</h1>
  <template v-if="error">
    <p role="alert">{{ error }}</p>
    <button :disabled="busy" @click="refresh">重新获取租户</button>
  </template>
  <template v-else-if="tenants.length">
    <p>请选择本次要管理的租户。</p>
    <form @submit.prevent="confirm">
      <div class="options" role="radiogroup" aria-label="可管理的租户">
        <label v-for="tenant in tenants" :key="tenant.tenant_id">
          <input v-model="selected" type="radio" name="tenant" :value="tenant.tenant_id" :disabled="busy" />
          <span>{{ tenant.tenant_name }}
            <small v-if="tenants.some(t => t !== tenant && t.tenant_name === tenant.tenant_name)">{{ tenant.tenant_id }}</small>
          </span>
        </label>
      </div>
      <button :disabled="!selected || busy">{{ busy ? '正在确认…' : '确认进入' }}</button>
    </form>
  </template>
  <p v-else role="status">正在获取可管理的租户…</p>
</template>

<style scoped>
.options { display: grid; gap: 12px; max-height: 42svh; overflow-y: auto; }
label { grid-template-columns: 20px 1fr; align-items: center; gap: 12px; padding: 14px; border: 1px solid #7a928d; border-radius: 10px; cursor: pointer; }
label:has(:checked) { border-color: #006e61; background: #d5f6f0; font-weight: 600; }
input { margin: 0; width: 20px; height: 20px; min-height: 0; accent-color: #006e61; }
small { display: block; color: #526b67; }
</style>
