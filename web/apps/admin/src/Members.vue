<script setup lang="ts">
import { defineAsyncComponent, ref } from 'vue'
import { api, Failure, user, type Status } from './api'
import { invitationMode } from './memberMode'
import Invitations from './Invitations.vue'
import Records from './Records.vue'
import Editor from './Editor.vue'

interface Member {
  account_id:string; member_name:string|null; display_name:string; phone_masked:string|null; member_status:Status|'REMOVED'
  iam_role:'TENANT_ADMIN'|'MEMBER'; joined_at:number
}
type Action = '编辑称呼'|'禁用成员'|'恢复成员'|'移除成员'
const path = 'tenants/' + user.value!.tenant_id + '/members'
const list = ref<{refresh():void}>()
const mode = ref<Action>()
const item = ref<Member>()
const name = ref('')
const LegacyMemberAdd = invitationMode ? undefined : defineAsyncComponent(() => import('./LegacyMemberAdd.vue'))
const inviting = ref(false)
const openOnMount = ref(false)
const notice = ref('')

function showInvitations(create: boolean) {
  openOnMount.value = create
  inviting.value = true
}

function open(action: Action, row: Member) {
  item.value = row
  mode.value = action
  notice.value = ''
  name.value = row.member_name || ''
}

function refresh(message = '') {
  notice.value = message
  list.value?.refresh()
}

async function save() {
  if (!item.value) return
  const target = path + '/' + item.value.account_id
  try {
    if (mode.value === '移除成员') await api(target, 'DELETE')
    else if (mode.value === '编辑称呼') await api(target, 'PATCH', { member_name: name.value.trim() || null })
    else await api(target, 'PATCH', { status: mode.value === '禁用成员' ? 'DISABLED' : 'ACTIVE' })
  } catch (error) {
    if (error instanceof Failure && error.status === 409) {
      throw new Failure(409, error.code, '操作冲突，请刷新列表后核对成员状态。')
    }
    throw error
  }
  mode.value = undefined
  refresh()
}
</script>
<template>
  <div v-if="invitationMode" class="bar" role="group" aria-label="成员管理视图">
    <button :class="{primary: !inviting}" :aria-pressed="!inviting" @click="inviting = false">企业成员</button>
    <button :class="{primary: inviting}" :aria-pressed="inviting" @click="showInvitations(false)">邀请记录</button>
  </div>
  <Invitations v-if="invitationMode && inviting" :open-on-mount="openOnMount" />
  <template v-else>
    <p v-if="notice" role="status" class="panel">{{ notice }}</p>
    <!-- @vue-generic {Member} -->
    <Records ref="list" :path="path" :title="user?.tenant_name + ' · 成员'" search="姓名、手机号或后四位">
      <template #tools>
        <button v-if="invitationMode" class="primary" @click="showInvitations(true)">邀请成员</button>
        <LegacyMemberAdd v-else :path="path" @saved="refresh" />
      </template>
      <template #head><th>成员</th><th>角色</th><th>加入日期</th><th>状态</th><th>操作</th></template>
      <template #default="{items}">
        <tr v-for="row in items" :key="row.account_id">
          <td>{{ row.display_name }}<small>{{ row.phone_masked || '专用账号' }}</small></td>
          <td>{{ row.phone_masked === null && row.iam_role === 'TENANT_ADMIN' ? '租户管理员':'普通成员' }}</td>
          <td>{{ new Date(row.joined_at*1000).toLocaleDateString() }}</td>
          <td><span :class="row.member_status">{{ {ACTIVE:'正常',DISABLED:'已禁用',REMOVED:'已移除'}[row.member_status] }}</span></td>
          <td v-if="row.phone_masked === null && row.iam_role === 'TENANT_ADMIN'">唯一管理员</td>
          <td v-else-if="row.member_status!=='REMOVED'">
            <button @click="open('编辑称呼',row)">编辑</button>
            <button @click="open(row.member_status==='ACTIVE'?'禁用成员':'恢复成员',row)">{{ row.member_status==='ACTIVE'?'禁用':'恢复' }}</button>
            <button @click="open('移除成员',row)">移除</button>
          </td>
          <td v-else>{{ invitationMode ? '需重新邀请加入' : '按原手机号重新添加可恢复' }}</td>
        </tr>
      </template>
    </Records>
    <Editor v-if="mode && item" :title="mode" :submit="save" :action="mode === '编辑称呼' ? '保存' : mode"
      :danger="mode !== '编辑称呼'" @close="mode = undefined">
      <strong>{{ item.display_name }} · {{ item.phone_masked }}</strong>
      <template v-if="mode === '编辑称呼'">
        <label>企业内称呼<input v-model="name" autocomplete="off"></label>
        <small>仅在本企业显示。留空恢复账号的全局展示名。</small>
      </template>
      <p v-else>确认在「{{ user?.tenant_name }}」执行“{{ mode }}”？变更仅影响本租户。</p>
    </Editor>
  </template>
</template>
