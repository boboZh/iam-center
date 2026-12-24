<script setup lang="ts">
import { ref, shallowRef } from 'vue'
import { api, roles, user, phoneNumber, explain, type Credential, type Status } from './api'
import Records from './Records.vue'
import Editor from './Editor.vue'
import Credentials from './Credentials.vue'

interface Account {
  account_id:string; display_name:string; username:string|null; phone_masked:string|null
  status:Status; account_type:'PERSONAL'|'PLATFORM'|'TENANT_ADMIN'
  platform_role:keyof typeof roles|null; must_change_password:boolean
}
interface Identity { id:string; app_id:string; created_at:number }
type Action = '新建个人账号'|'禁用账号'|'启用账号'|'平台角色'|'重置密码'|'微信绑定'|'解除绑定'
const list = ref<{refresh():void}>()
const item = shallowRef<Account>()
const mode = ref<Action>()
const phone = ref('')
const name = ref('')
const role = ref('')
const bindings = ref<Identity[]>()
const binding = ref<Identity>()
const error = ref('')
const created = ref<Credential>()
const reset = ref<{initial_password:string; must_change_password:boolean}>()
function path() { return 'accounts/' + item.value!.account_id }
async function open(action:Action,row?:Account) {
  mode.value = action
  item.value = row
  phone.value = name.value = error.value = ''
  role.value = row?.platform_role || ''
  if (action === '微信绑定') {
    bindings.value = undefined
    try {
      const data = await api<Identity[]>(path() + '/identities')
      if (item.value === row) bindings.value = data
    } catch (failure) { if (item.value === row) error.value = explain(failure) }
  }
}
async function save() {
  switch (mode.value) {
    case '新建个人账号': {
      const username = phoneNumber(phone.value)
      const result = await api<{account:Account; initial_password:string}>('accounts','POST',{
        phone:username, display_name:name.value.trim() || undefined,
      })
      created.value = {username,initial_password:result.initial_password}
      phone.value = name.value = ''
      break
    }
    case '重置密码': reset.value = await api(path() + '/reset-password','POST'); break
    case '平台角色': await api(path() + '/platform-role','PUT',{platform_role:role.value || null}); break
    case '解除绑定': await api(path() + '/identities/' + binding.value!.id,'DELETE'); break
    case '禁用账号':
    case '启用账号': await api(path() + '/status','PUT',{status:mode.value==='禁用账号' ? 'DISABLED':'ACTIVE'}); break
    default: return
  }
  mode.value = undefined
  list.value?.refresh()
}
</script>
<template>
  <!-- @vue-generic {Account} -->
  <Records ref="list" path="accounts" title="账号列表" search="姓名、用户名、手机号或后四位">
    <template #tools><button class="primary" @click="open('新建个人账号')">新建个人账号</button></template>
    <template #head><th>账号</th><th>类型</th><th>平台角色</th><th>状态</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.account_id">
        <td>{{ row.display_name }}<small>{{ row.username || row.phone_masked }}</small></td>
        <td>{{ {PERSONAL:'个人',TENANT_ADMIN:'租户专用',PLATFORM:'平台专用'}[row.account_type] }}</td>
        <td>{{ row.platform_role ? roles[row.platform_role] : '—' }}</td>
        <td><span :class="row.status">{{ row.status==='ACTIVE' ? '正常':'已禁用' }}</span><small v-if="row.must_change_password">待改密</small></td>
        <td>
          <button @click="open(row.status==='ACTIVE'?'禁用账号':'启用账号',row)">{{ row.status==='ACTIVE'?'禁用':'启用' }}</button>
          <button @click="open('重置密码',row)">重置密码</button>
          <button v-if="user?.role==='PLATFORM_SUPER_ADMIN' && row.account_type!=='TENANT_ADMIN'" @click="open('平台角色',row)">平台角色</button>
          <button v-if="row.account_type==='PERSONAL'" @click="open('微信绑定',row)">微信绑定</button>
        </td>
      </tr>
    </template>
  </Records>
  <Editor v-if="mode" :title="mode" :submit="mode==='微信绑定' ? undefined : save" :danger="['重置密码','禁用账号','解除绑定'].includes(mode)"
    :action="mode==='平台角色'?'确认角色':mode" @close="mode=undefined">
    <template v-if="mode==='新建个人账号'">
      <label>手机号<input type="tel" v-model="phone" required pattern="\s*(?:\+86\s*)?(?:[0-9]\s*){11}" autocomplete="off"></label>
      <label>显示名称（选填）<input v-model="name"></label>
    </template>
    <template v-else-if="item">
      <strong>{{ item.display_name }} · {{ item.username || item.phone_masked }}</strong>
      <small>{{ item.account_id }}</small>
      <template v-if="mode==='平台角色'">
        <label>角色<select v-model="role" aria-label="角色">
          <option value="">无平台角色</option><option value="PLATFORM_ADMIN">平台管理员</option><option value="PLATFORM_AUDITOR">平台审计员</option>
        </select></label>
        <small>变更会撤销已有管理会话，不授予租户管理权限。</small>
      </template>
      <template v-else-if="mode==='微信绑定'">
        <p v-if="error" role="alert">{{ error }}</p><p v-else-if="!bindings">正在查询…</p>
        <p v-else-if="!bindings.length">暂无微信绑定</p>
        <div v-for="link in bindings" :key="link.id">{{ link.app_id }} · {{ new Date(link.created_at*1000).toLocaleDateString() }}
          <button type="button" @click="binding=link; mode='解除绑定'">解绑</button>
        </div>
      </template>
      <p v-else-if="mode==='解除绑定'">确认解除此账号与小程序 {{ binding?.app_id }} 的微信绑定？</p>
      <p v-else-if="mode==='重置密码'">请先核验本人身份。重置会撤销所有会话，保留微信绑定，新密码仅展示一次。</p>
      <p v-else>{{ mode==='禁用账号'?'全局禁用将撤销全部会话并影响所有租户。':'重新启用不会恢复旧会话。' }}</p>
    </template>
  </Editor>
  <Credentials v-if="created" :value="created" @close="created=undefined"/>
  <Editor v-if="reset" title="密码已重置" @close="reset=undefined">
    <label>一次性展示的新密码<input readonly :value="reset.initial_password"></label>
    <p>{{ reset.must_change_password ? '本人需在网页端登录并修改密码。' : '本人可以使用新密码直接登录。' }}</p>
  </Editor>
</template>
