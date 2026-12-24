<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, allPages, explain, type Product } from './api'
import Editor from './Editor.vue'
import Records from './Records.vue'

interface Client {
  client_id:string; client_name:string; client_type:'WEB'|'WECHAT_MINI'; product_id:string|null
  redirect_uris:string[]; wechat_app_id:string|null; wechat_app_secret_ref:string|null
}
type Action = '登记客户端'|'替换配置'|'轮换密钥'
const list = ref<{refresh():void}>()
const products = ref<Product[]>([])
const error = ref('')
const selected = ref<Client>()
const mode = ref<Action>()
const name = ref('')
const nameTooLong = computed(() => Array.from(name.value.trim()).length > 200)
const type = ref<Client['client_type']>('WEB')
const product = ref('')
const redirects = ref('')
const appId = ref('')
const secretRef = ref('')
const result = ref<{id:string;secret?:string}>()
const feedback = ref('')
const eligible = computed(() => products.value.filter(p => type.value==='WEB' || p.product_code==='FORM'))
const invalidRef = computed(() => /[=\s]|[0-9a-f]{32}/i.test(secretRef.value))
async function load() {
  error.value = ''
  try { products.value = await allPages<Product>('products') }
  catch (e) { error.value = explain(e) }
}
onMounted(load)
function open(action:Action, row?:Client) {
  if (row?.client_id==='iam-admin-web') return
  selected.value = row
  mode.value = action
  type.value = row?.client_type || 'WEB'
  name.value = row?.client_name || ''
  product.value = row?.product_id || ''
  redirects.value = row?.redirect_uris.join('\n') || ''
  appId.value = row?.wechat_app_id || ''
  secretRef.value = row?.wechat_app_secret_ref || ''
  feedback.value = ''
}
async function save() {
  const item = selected.value
  if (item && mode.value==='轮换密钥') {
    const response = await api<{client_secret:string}>('clients/' + item.client_id + '/rotate-secret','POST')
    result.value = {id:item.client_id, secret:response.client_secret}
  } else {
    const config = type.value==='WEB'
      ? {redirect_uris: redirects.value.split('\n').map(s => s.trim()).filter(Boolean)}
      : {wechat_app_id:appId.value.trim(),wechat_app_secret_ref:secretRef.value}
    if (item) {
      await api('clients/' + item.client_id + '/configuration','PUT',config)
    } else {
      const response = await api<{client:Client; client_secret?:string}>('clients','POST',{
        client_name:name.value.trim(),client_type:type.value,product_id:product.value,...config,
      })
      result.value = {id:response.client.client_id,secret:response.client_secret}
    }
  }
  mode.value = undefined
  list.value?.refresh()
}
async function copy(value:string) {
  try { await navigator.clipboard.writeText(value); feedback.value='已复制' }
  catch { feedback.value='请选中文本手动复制。' }
}
</script>
<template>
  <p v-if="error" role="alert">{{ error }} <button @click="load">重新加载产品</button></p>
  <!-- @vue-generic {Client} -->
  <Records ref="list" title="接入客户端" path="clients" search="名称或客户端标识">
    <template #tools><button class="primary" @click="open('登记客户端')">登记客户端</button></template>
    <template #head><th>名称与标识</th><th>接入类型</th><th>关联产品</th><th>回调地址或 AppID</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.client_id">
        <td>{{ row.client_name }}<small>{{ row.client_id }}</small></td>
        <td>{{ row.client_type==='WEB'?'Web':'微信小程序' }}</td>
        <td>{{ row.product_id ? products.find(p=>p.product_id===row.product_id)?.product_name || row.product_id : '管理平台' }}</td>
        <td><div v-for="uri in row.redirect_uris" :key="uri">{{ uri }}</div>{{ row.wechat_app_id }}</td>
        <td v-if="row.client_id==='iam-admin-web'">只读 · 部署运维维护</td>
        <td v-else><button @click="open('替换配置',row)">替换配置</button>
          <button v-if="row.client_type==='WEB'" @click="open('轮换密钥',row)">轮换密钥</button></td>
      </tr>
    </template>
  </Records>
  <Editor v-if="mode" :title="mode" :submit="save" :action="mode" :danger="!!selected"
    :disabled="(!selected && (!name.trim() || nameTooLong)) || (type==='WECHAT_MINI' && invalidRef)" @close="mode=undefined">
    <strong v-if="selected">{{ name }} · {{ selected.client_id }}</strong>
    <p v-if="mode==='轮换密钥'">确认后旧密钥立即失效，请同步更新业务服务端。新密钥仅展示一次。</p>
    <template v-else>
      <template v-if="!selected">
        <label>客户端名称<input v-model="name" required></label>
        <small v-if="nameTooLong" role="alert" class="warning">客户端名称不能超过 200 个字符。</small>
        <label>接入类型<select aria-label="接入类型" v-model="type" @change="product=''">
          <option value="WEB">Web</option><option value="WECHAT_MINI">微信小程序</option>
        </select></label>
        <label>关联产品<select required aria-label="关联产品" v-model="product">
          <option value="">请选择产品</option><option v-for="p in eligible" :key="p.product_id" :value="p.product_id">{{ p.product_name }} · {{ p.product_code }}</option>
        </select></label>
        <small v-if="!eligible.length">{{ type==='WEB'?'请先创建产品。':'微信小程序仅支持 FORM，请先创建该产品。' }}</small>
      </template>
      <template v-if="type==='WEB'">
        <label>回调地址白名单<textarea v-model="redirects" required rows="4" placeholder="https://example.org/callback"></textarea></label>
        <small>每行一个完整地址，不能重复。保存将替换全部回调地址。</small>
      </template>
      <template v-else>
        <label>微信 AppID<input v-model="appId" required></label>
        <label>服务端配置引用<input v-model="secretRef" required placeholder="WECHAT_REPORT_APP_SECRET" autocomplete="off"></label>
        <small :class="{warning:invalidRef}">仅填写配置名或路径，禁止填写 AppSecret 明文。</small>
      </template>
    </template>
  </Editor>
  <Editor v-if="result" title="客户端凭证" @close="result=undefined">
    <label>客户端标识<input readonly :value="result.id"></label>
    <button type="button" @click="copy(result.id)">复制标识</button>
    <template v-if="result.secret">
      <label>新密钥<input readonly :value="result.secret" autocomplete="off"></label>
      <small class="warning">密钥仅本次可见，请交由业务服务端保管。</small>
      <button type="button" @click="copy(result.secret)">复制密钥</button>
    </template>
    <small role="status">{{ feedback }}</small>
  </Editor>
</template>
