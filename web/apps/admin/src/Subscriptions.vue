<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { api, allPages, explain, Failure, type Status, type Product, type Tenant } from './api'
import Records from './Records.vue'
import Editor from './Editor.vue'

interface Subscription {
  product_id:string
  status:Status
  starts_at:number
  expires_at:number|null
  entitlement_version:number
}
const props = defineProps<{tenant:Tenant; guided?:boolean}>()
defineEmits<{close:[]}>()
const path = 'tenants/' + props.tenant.tenant_id + '/subscriptions'
const subscriptions = ref(new Map<string,Subscription>())
const error = ref('')
const loading = ref(false)
const conflict = ref('')
const product = ref<Product>()
const current = ref<Subscription>()
const start = ref('')
const end = ref('')
const permanent = ref(false)
const disabling = ref(false)
const action = computed(() => disabling.value ? '停用订阅' : !current.value ? '开通订阅' :
  current.value.status === 'DISABLED' ? '恢复订阅' : '更新订阅')
function utc(seconds:number) { return new Date(seconds*1000).toISOString().slice(0,19) }
function stamp(value:string) { return Date.parse(value + 'Z')/1000 }
const valid = computed(() => {
  const from = stamp(start.value)
  return from >= 0 && from <= 253402300799 && (permanent.value || stamp(end.value)>from && stamp(end.value)<=253402300799)
})
async function readSubscriptions() {
  const rows = await allPages<Subscription>(path)
  if (rows.some(row => !Number.isSafeInteger(row.entitlement_version) || row.entitlement_version < 1)) {
    throw new Failure(0, 'INVALID_VERSION', '无法确认订阅版本，请刷新页面后重试。')
  }
  return new Map(rows.map(row => [row.product_id,row]))
}
async function load() {
  if (loading.value || product.value) return
  loading.value = true
  error.value = ''
  conflict.value = ''
  try {
    subscriptions.value = await readSubscriptions()
  } catch (failure) { error.value = explain(failure) }
  finally { loading.value = false }
}
onMounted(load)
function edit(row:Product, disable=false) {
  if (loading.value || product.value || error.value) return
  conflict.value = ''
  product.value = row
  current.value = subscriptions.value.get(row.product_id)
  disabling.value = disable
  start.value = utc(current.value?.starts_at ?? Math.floor(Date.now()/1000))
  end.value = current.value?.expires_at ? utc(current.value.expires_at) : ''
  permanent.value = current.value?.expires_at === null
}
async function save() {
  const id = product.value!.product_id
  const expectedVersion = current.value ? current.value.entitlement_version : 0
  // PUT 会同时替换状态和期限。若开窗后订阅有变，必须按最新信息重新选择操作。
  subscriptions.value = await readSubscriptions()
  const latest = subscriptions.value.get(id)
  if (latest?.entitlement_version !== current.value?.entitlement_version || latest?.status !== current.value?.status ||
      latest?.starts_at !== current.value?.starts_at || latest?.expires_at !== current.value?.expires_at) {
    product.value = undefined
    conflict.value = '订阅已变更，已刷新列表。请重新确认后操作。'
    return
  }
  const body = { status:disabling.value ? 'DISABLED' : 'ACTIVE', starts_at:stamp(start.value),
    expires_at:permanent.value ? null : stamp(end.value), expected_version:expectedVersion }
  try {
    const result = await api<Subscription>(path + '/' + id,'PUT',body)
    subscriptions.value.set(id,result)
    product.value = undefined
  } catch (failure) {
    if (!(failure instanceof Failure && failure.status === 409 && failure.code === 'RESOURCE_CONFLICT')) throw failure
    product.value = undefined
    await load()
    conflict.value = '订阅写入冲突，本次操作未执行。请核对最新状态和期限后重新操作。'
  }
}
function withSubscriptions(rows:Product[]) {
  return rows.map(row => ({ row, subscription: subscriptions.value.get(row.product_id) }))
}
function state(s:Subscription) {
  if (s.status==='DISABLED') return '已停用'
  const now = Date.now()/1000
  if (s.starts_at>now) return '未生效'
  return s.expires_at !== null && now>=s.expires_at ? '已到期' : '有效期内'
}
</script>
<template>
  <section class="panel bar">
    <button @click="$emit('close')">{{ guided && !subscriptions.size ? '跳过，返回租户' : '‹ 返回租户' }}</button>
    <h2>{{ tenant.tenant_name }} · 产品订阅</h2>
    <span>{{ tenant.tenant_code }}</span>
    <button :disabled="loading || !!product" @click="load">重新读取订阅</button>
  </section>
  <p v-if="guided && !subscriptions.size">租户已创建。可现在开通产品，也可稍后从租户列表进入「产品订阅」。</p>
  <p v-if="error" role="alert">{{ error }}</p>
  <p v-else-if="loading">正在读取订阅…</p>
  <p v-else-if="conflict" role="alert">{{ conflict }}</p>
  <!-- @vue-generic {Product} -->
  <Records v-show="!loading && !error" title="订阅配置" path="products" search="产品名称或编码" @refresh="load">
    <template #head><th>产品</th><th>订阅状态</th><th>起止时间（UTC）</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="{row, subscription: s} in withSubscriptions(items)" :key="row.product_id">
        <td>{{ row.product_name }}<small>{{ row.product_code }}</small>
          <small v-if="row.status==='DISABLED' || tenant.status==='DISABLED'" class="warning">产品或租户已停用</small></td>
        <td>{{ s ? state(s) : '未开通' }}</td>
        <td v-if="s">{{ utc(s.starts_at).replace('T',' ') }}<small>至 {{ s.expires_at===null ? '永久有效' : utc(s.expires_at).replace('T',' ') }}</small></td>
        <td v-else>—</td>
        <td><button @click="edit(row)">{{ !s ? '开通' : s.status==='ACTIVE' ? '调整期限' : '恢复' }}</button>
          <button v-if="s?.status==='ACTIVE'" @click="edit(row,true)">停用</button></td>
      </tr>
    </template>
  </Records>
  <Editor v-if="product" :title="action" :action="action" :submit="save" :danger="disabling" :disabled="!valid" @close="product=undefined">
    <strong>{{ tenant.tenant_name }} · {{ product.product_name }}</strong>
    <p v-if="disabling">立即停止本租户对该产品的访问，原订阅时间保留。</p>
    <template v-else>
      <label>开始时间（UTC）<input v-model="start" type="datetime-local" required step="1"></label>
      <label>有效期<select aria-label="有效期" v-model="permanent"><option :value="false">限期</option><option :value="true">永久</option></select></label>
      <label v-if="!permanent">截止时间（UTC）<input v-model="end" type="datetime-local" required step="1"></label>
      <small>时间采用 UTC，包含开始秒，不包含截止秒。截止必须晚于开始。</small>
    </template>
  </Editor>
</template>
