<script setup lang="ts">
import { ref } from 'vue'
import { api, Failure, orgAvailable, user, type AdminMembership as Member } from './api'
import Relations from './org/Relations.vue'
import Invitations from './Invitations.vue'
import Records from './Records.vue'
import Editor from './Editor.vue'

type Action = '编辑称呼'|'禁用成员'|'恢复成员'|'移除成员'
const tenantPath = 'tenants/' + user.value!.tenant_id
const path = tenantPath + '/members'
const list = ref<{refresh():void}>()
const mode = ref<Action>()
const item = ref<Member>()
const name = ref('')
const tab = ref<'members'|'invitations'|'relations'>('members')
const openOnMount = ref(false)

function showInvitations(create: boolean) {
  openOnMount.value = create
  tab.value = 'invitations'
}

function open(action: Action, row: Member) {
  item.value = row
  mode.value = action
  name.value = row.member_name || ''
}

async function save() {
  if (!item.value) return
  const target = tenantPath + '/memberships/' + item.value.membership_id + '?expected_version=' + item.value.membership_version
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
  list.value?.refresh()
}
</script>
<template>
  <div class="bar" role="group" aria-label="成员管理视图">
    <button :class="{primary: tab === 'members'}" :aria-pressed="tab === 'members'" @click="tab = 'members'">企业成员</button>
    <button :class="{primary: tab === 'invitations'}" :aria-pressed="tab === 'invitations'" @click="showInvitations(false)">邀请记录</button>
    <button v-if="orgAvailable" :class="{primary: tab === 'relations'}" :aria-pressed="tab === 'relations'"
      @click="tab = 'relations'">归属与管辖</button>
  </div>
  <Relations v-if="tab === 'relations' && orgAvailable" />
  <Invitations v-else-if="tab === 'invitations'" :open-on-mount="openOnMount" />
  <template v-else>
    <!-- @vue-generic {Member} -->
    <Records ref="list" :path="path" :title="user?.tenant_name + ' · 成员'" search="姓名、手机号或后四位">
      <template #tools>
        <button class="primary" @click="showInvitations(true)">邀请成员</button>
      </template>
      <template #head><th>成员</th><th>角色</th><th>加入日期</th><th>状态</th><th>操作</th></template>
      <template #default="{items}">
        <tr v-for="row in items" :key="row.membership_id">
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
          <td v-else>历史记录 · 需重新邀请加入</td>
        </tr>
      </template>
    </Records>
    <Editor v-if="mode && item"
      :title="mode === '移除成员' ? '确认移除员工「' + item.display_name + '」？' : mode"
      :submit="save" :action="mode === '编辑称呼' ? '保存' : mode === '移除成员' ? '确认移除' : mode"
      :danger="mode !== '编辑称呼'" @close="mode = undefined">
      <strong>{{ item.display_name }} · {{ item.phone_masked }}</strong>
      <template v-if="mode === '编辑称呼'">
        <label>企业内称呼<input v-model="name" autocomplete="off"></label>
        <small>仅在本企业显示。留空恢复账号的全局展示名。</small>
      </template>
      <template v-else-if="mode === '移除成员'">
        <small>所属企业 · {{ user?.tenant_name }}</small>
        <p>移除后不可恢复，将立即下线其在本企业的所有会话并撤销本次任职的角色授权，建议业务交接完成后操作；如需暂停访问可先使用「禁用」</p>
      </template>
      <p v-else>确认在「{{ user?.tenant_name }}」执行“{{ mode }}”？变更仅影响本租户。</p>
    </Editor>
  </template>
</template>
