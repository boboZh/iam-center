<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { allPages, api, explain, type Product } from './api'
import Editor from './Editor.vue'

interface Client {
  client_id:string
  client_name:string
  product_id:string|null
  client_type:string
  redirect_uris:string[]
}
const props = defineProps<{ product:Product }>()
const emit = defineEmits<{ close:[], saved:[] }>()
const clients = ref<Client[]>()
const error = ref('')
const clientId = ref(props.product.default_web_client_id || '')
const url = ref(props.product.entry_url || '')
const selected = computed(() => clients.value?.find(c => c.client_id === clientId.value))
onMounted(async () => {
  try {
    const rows = await allPages<Client>('clients')
    clients.value = rows.filter(c => c.product_id === props.product.product_id && c.client_type === 'WEB')
  } catch (e) { error.value = explain(e) }
})

const warning = computed(() => {
  if (!clientId.value || !selected.value || !url.value) return ''
  try {
    const target = new URL(url.value)
    if (!url.value.startsWith('https://') || /[@?#]/.test(url.value)) return '请填写不含用户信息、查询参数和片段的 HTTPS 地址。'
    const callbacks = selected.value.redirect_uris.map(value => new URL(value))
    if (!callbacks.some(c => c.origin === target.origin)) return '入口地址须与所选客户端的一个回调地址同源。'
    if (callbacks.some(c => c.href === target.href)) return '入口地址不能是回调地址。'
    return ''
  } catch { return '请检查入口地址和客户端回调地址。' }
})
const disabled = computed(() => !clients.value || (clientId.value
  ? !selected.value || !url.value || !!warning.value
  : !props.product.default_web_client_id))

async function save() {
  await api('products/' + props.product.product_id, 'PATCH', {
    default_web_client_id: clientId.value || null,
    entry_url: clientId.value ? url.value : null,
  })
  emit('saved')
}
</script>

<template>
  <Editor title="配置入口" :submit="save" :disabled="disabled" @close="emit('close')">
    <strong>{{ product.product_name }}（{{ product.product_code }}）</strong>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="!clients" role="status">正在读取客户端…</p>
    <template v-else>
      <label>默认 Web 客户端
        <select aria-label="默认 Web 客户端" v-model="clientId">
          <option value="">不配置入口</option>
          <option v-for="client in clients" :key="client.client_id" :value="client.client_id">
            {{ client.client_name }}（{{ client.client_id }}）
          </option>
        </select>
      </label>
      <small v-if="!clients.length">请先在「OAuth 客户端」中为此产品登记 Web 客户端。</small>
      <small v-if="selected" class="client-details">客户端标识：{{ selected.client_id }}</small>
      <template v-if="clientId">
        <label>产品入口地址<input v-model.trim="url" required type="url" placeholder="https://app.example.com/start"></label>
        <small>填写与回调同源的 HTTPS 页面地址，不能使用回调地址或携带查询参数、片段。</small>
        <small v-if="selected" class="client-details">已登记回调：{{ selected.redirect_uris.join('、') }}</small>
        <p v-if="warning" role="alert">{{ warning }}</p>
      </template>
      <small v-else>未配置入口时，受邀人仍可加入企业，但无法从邀请页直接进入该产品。</small>
    </template>
  </Editor>
</template>

<style scoped>
.client-details { overflow-wrap: anywhere }
</style>
