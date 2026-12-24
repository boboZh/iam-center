<script setup lang="ts">
import { ref } from 'vue'
import { api, Failure, user, phoneNumber, type Credential, type Status } from './api'
import Records from './Records.vue'
import Editor from './Editor.vue'
import Credentials from './Credentials.vue'

interface Member {
  account_id:string; display_name:string; phone_masked:string|null; member_status:Status|'REMOVED'
  iam_role:'TENANT_ADMIN'|'MEMBER'; joined_at:number
}
type Action = '添加成员'|'禁用成员'|'恢复成员'|'移除成员'|'设为管理员'|'撤销管理员'
const path = 'tenants/' + user.value!.tenant_id + '/members'
const list = ref<{refresh():void}>()
const mode = ref<Action>()
const item = ref<Member>()
const name = ref('')
const phone = ref('')
const created = ref<Credential>()
const notice = ref('')
function open(action:Action,row?:Member) {
  item.value = row
  mode.value = action
  notice.value = phone.value = name.value = ''
}
async function save() {
  if (!item.value) {
    const username = phoneNumber(phone.value)
    const result = await api<{created:true;initial_password:string}|{created:false}>(path,'POST',
      {phone:username,member_name:name.value.trim() || undefined})
    if (result.created) created.value = {username,initial_password:result.initial_password}
    else notice.value = '已加入本租户，已有账号沿用原密码。'
    phone.value = name.value = ''
  } else {
    const target = path + '/' + item.value.account_id
    try {
      if (mode.value==='移除成员') await api(target,'DELETE')
      else if (mode.value==='设为管理员' || mode.value==='撤销管理员') {
        await api(target,'PATCH',{iam_role:mode.value==='设为管理员'?'TENANT_ADMIN':'MEMBER'})
      } else await api(target,'PATCH',{status:mode.value==='禁用成员'?'DISABLED':'ACTIVE'})
    } catch (e) {
      if (e instanceof Failure && e.status===409) throw new Failure(409,e.code,'操作冲突。请确认至少保留一名有效管理员，且不能移除专用管理员。')
      throw e
    }
  }
  mode.value = undefined
  list.value?.refresh()
}
</script>
<template>
  <p v-if="notice" role="status" class="panel">{{ notice }}</p>
  <!-- @vue-generic {Member} -->
  <Records ref="list" :path="path" :title="user?.tenant_name + ' · 成员'" search="姓名、手机号或后四位">
    <template #tools><button class="primary" @click="open('添加成员')">添加成员</button></template>
    <template #head><th>成员</th><th>角色</th><th>加入日期</th><th>状态</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.account_id">
        <td>{{ row.display_name }}<small>{{ row.phone_masked || '专用账号' }}</small></td>
        <td>{{ row.iam_role==='TENANT_ADMIN'?'租户管理员':'普通成员' }}</td>
        <td>{{ new Date(row.joined_at*1000).toLocaleDateString() }}</td>
        <td><span :class="row.member_status">{{ {ACTIVE:'正常',DISABLED:'已禁用',REMOVED:'已移除'}[row.member_status] }}</span></td>
        <td v-if="row.member_status!=='REMOVED'">
          <button @click="open(row.member_status==='ACTIVE'?'禁用成员':'恢复成员',row)">{{ row.member_status==='ACTIVE'?'禁用':'恢复' }}</button>
          <button @click="open(row.iam_role==='MEMBER'?'设为管理员':'撤销管理员',row)">{{ row.iam_role==='MEMBER'?'设为管理员':'撤销管理员' }}</button>
          <button v-if="row.phone_masked" @click="open('移除成员',row)">移除</button>
        </td>
        <td v-else>按原手机号重新添加可恢复</td>
      </tr>
    </template>
  </Records>
  <Editor v-if="mode" :title="mode" :submit="save" :action="mode" :danger="!!item" @close="mode=undefined">
    <template v-if="!item">
      <label>手机号<input v-model="phone" type="tel" required pattern="\s*(?:\+86\s*)?(?:[0-9]\s*){11}" autocomplete="off"></label>
      <label>成员名称（选填）<input v-model="name"></label>
      <small>新账号只展示一次初始密码。已有或恢复的账号沿用原密码，恢复后默认为普通成员。</small>
    </template>
    <template v-else>
      <strong>{{ item.display_name }} · {{ item.phone_masked || '专用账号' }}</strong>
      <p>确认在「{{ user?.tenant_name }}」执行“{{ mode }}”？变更仅影响本租户。请保留至少一名有效管理员。</p>
    </template>
  </Editor>
  <Credentials v-if="created" :value="created" @close="created=undefined"/>
</template>
