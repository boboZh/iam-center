<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { api, Failure, type Credential, type Tenant } from './api'
import { previewTenantCode } from './tenantCode'
import Records from './Records.vue'
import Editor from './Editor.vue'
import Subscriptions from './Subscriptions.vue'
import Credentials from './Credentials.vue'

const tenant = ref<Tenant>()
const list = ref<{refresh():void}>()
const mode = ref<'新建租户'|'更正名称'|'停用租户'|'启用租户'>()
const selected = ref<Tenant>()
const name = ref('')
const nameTooLong = computed(() => Array.from(name.value.trim()).length > 100)
const code = ref('')
const preview = computed(() => previewTenantCode(code.value))
const availability = ref('')
const credential = ref<Credential>()
const created = ref<Tenant>()

function continueToSubscriptions() {
  credential.value = undefined
  tenant.value = created.value
}
function backToTenants() {
  tenant.value = undefined
  created.value = undefined
}

let generation = 0
watch(code, () => { ++generation; availability.value = '' }, {flush:'sync'})
function open(action: typeof mode.value, item?:Tenant) {
  mode.value = action
  selected.value = item
  name.value = item?.tenant_name || ''
  code.value = item?.tenant_code || ''
  availability.value = ''
}
async function checkCode() {
  const value = preview.value
  if (!value.valid) return
  const id = ++generation
  availability.value = '正在检查…'
  try {
    const answer = await api<{available:boolean}>('tenant-code-availability?tenant_code=' + value.tenantCode)
    if (id === generation) availability.value = answer.available ? '可用，提交时将再次检查。' : '编码或用户名已占用，请换码。'
  } catch {
    if (id === generation) availability.value = '暂时无法预查，提交时将再次检查。'
  }
}
async function save() {
  const item = selected.value
  const tenant_name = name.value.trim()
  if (!item) {
    if (!preview.value.valid) return
    try {
      const result = await api<Credential & {tenant: Tenant}>('tenants','POST',{tenant_name, tenant_code:preview.value.tenantCode})
      created.value = result.tenant
      credential.value = { username: result.username, initial_password: result.initial_password }
    } catch (e) {
      if (e instanceof Failure && e.status === 409) {
        ++generation
        availability.value = '编码或用户名已占用，请换码。'
        return
      }
      throw e
    }
  } else if (mode.value === '更正名称') {
    await api('tenants/' + item.tenant_id, 'PATCH', {tenant_name})
  } else {
    await api('tenants/' + item.tenant_id + '/status','PUT',{status:item.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE'})
  }
  mode.value = undefined
  list.value?.refresh()
}
</script>
<template>
  <Subscriptions v-if="tenant" :tenant="tenant" :guided="!!created" @close="backToTenants"/>
  <!-- @vue-generic {Tenant} -->
  <Records v-else ref="list" path="tenants" title="租户列表" search="租户名称或编码">
    <template #tools><button class="primary" @click="open('新建租户')">新建租户</button></template>
    <template #head><th>租户名称</th><th>租户编码</th><th>状态</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.tenant_id">
        <td>{{ row.tenant_name }}</td><td>{{ row.tenant_code }}</td>
        <td><span :class="row.status">{{ row.status === 'ACTIVE' ? '启用中' : '已停用' }}</span></td>
        <td><button @click="tenant=row">产品订阅</button><button @click="open('更正名称',row)">更正名称</button>
          <button @click="open(row.status === 'ACTIVE' ? '停用租户' : '启用租户',row)">{{ row.status === 'ACTIVE' ? '停用' : '启用' }}</button></td>
      </tr>
    </template>
  </Records>
  <Editor v-if="mode" :title="mode" :submit="save" :danger="mode==='停用租户'" :action="mode"
    :disabled="!name.trim() || nameTooLong || (!selected && (!preview.valid || availability.includes('占用')))" @close="mode=undefined">
    <template v-if="!selected || mode==='更正名称'">
      <label>租户名称<input required v-model="name"></label>
      <small v-if="nameTooLong" role="alert" class="warning">租户名称不能超过 100 个字符。</small>
      <label>租户编码<input required v-model="code" :readonly="!!selected" @blur="!selected && checkCode()"></label>
      <small>编码创建后永久不可修改，停用也不会释放。</small>
      <template v-if="!selected">
        <small v-if="!preview.valid">{{ preview.message }}</small>
        <label>管理员用户名<input readonly :value="preview.valid ? preview.username : ''"></label>
        <div role="status">{{ availability }}</div>
      </template>
    </template>
    <p v-else>确认{{ mode }}「{{ selected.tenant_name }}」？{{ selected.status==='ACTIVE' ? '该租户现有会话将失效。' : '原有会话不会恢复。' }}</p>
  </Editor>
  <Credentials v-if="credential" :value="credential" guided @close="continueToSubscriptions"/>
</template>
