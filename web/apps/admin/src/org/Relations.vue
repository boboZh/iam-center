<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { can, liveWorkspace, explain } from '../api'
import { all, type Role } from './policy'
import { useRequest } from './model'
import { label, usePage, type OrgNode } from './model'
import NodeBrowser from './NodeBrowser.vue'
import MemberDetails from './MemberDetails.vue'

interface Member {membership_id:string; display_name:string; status:'ACTIVE'|'DISABLED'; phone_masked?:string}
const roleId=ref(''), roleError=ref('')
const roles=ref<Role[]>([])
const {run}=useRequest()
onMounted(()=>{
  if (liveWorkspace.value && can('role.read')) run(async signal=>{
    roles.value=await all<Role>('roles',signal)
  }, e=>{roleError.value=explain(e)})
})
const query = ref('')
const status = ref('')
const node = ref<OrgNode>()
const picking = ref(false)
const selected = ref('')
const detail = ref<InstanceType<typeof MemberDetails>>()
const generation = ref(0)
const notice = ref('')
const {rows,next,busy,error,load} = usePage<Member>(() => {
  const params = new URLSearchParams()
  if (query.value.trim()) params.set('query',query.value.trim())
  if (status.value) params.set('status',status.value)
  if (roleId.value) params.set('role_id',roleId.value)
  if (node.value) params.set('node_id',node.value.id)
  return 'members?' + params
}, (page,allRows) => {
  if (!selected.value) return
  // 只用本次成功返回的行判断状态。追加分页时不能用旧页覆盖较新的详情。
  const current = page.items.find(row => row.membership_id === selected.value)
  if (current) {
    // 读完且已禁用的详情才可复用为只读。收到禁用时中止在途读取，
    // 收到正常时保留在途的冲突比对，仅对已禁用的详情重新取数。
    const wasDisabled = detail.value?.status === 'DISABLED'
    if ((current.status === 'DISABLED') !== wasDisabled) generation.value++
    return
  }
  if (page.next_cursor || query.value.trim() || status.value || node.value || roleId.value) return
  if (!allRows.some(row => row.membership_id === selected.value)) {
    selected.value = ''
    notice.value = '该成员已不在当前名单中，原输入已清除。'
  }
})
function close(message:string) {
  selected.value = ''
  notice.value = message
  if (message) load()
}
</script>
<template>
  <div class="org-layout">
    <section class="panel">
      <div class="bar"><h2>个人任职</h2><button @click="load()">刷新名单</button></div>
      <div class="org-browser">
        <input type="search" v-model="query" aria-label="搜索成员" placeholder="搜索成员">
        <select v-if="roles.length" v-model="roleId" aria-label="按角色筛选"><option value="">全部角色</option>
          <option v-for="r in roles" :key="r.id" :value="r.id">{{r.name}}</option>
        </select>
        <p v-if="roleError" role="alert">{{roleError}}</p>
        <div class="inline">
          <select v-model="status" aria-label="成员状态"><option value="">全部状态</option>
            <option value="ACTIVE">正常</option><option value="DISABLED">已禁用</option>
          </select>
          <button v-if="can('org.read')" class="org-code" :aria-expanded="picking" @click="picking=!picking">{{ node ? label(node) : '按节点筛选' }}</button>
          <button v-if="node" @click="node=undefined">清除筛选</button>
        </div>
        <NodeBrowser v-if="picking" @pick="node=$event; picking=false"/>
        <button v-for="row in rows" :key="row.membership_id" class="org-item"
          :class="{chosen:selected===row.membership_id}" @click="selected=row.membership_id; notice=''">
          <span>{{ row.display_name }}<small>{{ row.phone_masked }}</small></span>
          <span :class="row.status">{{ row.status==='ACTIVE'?'正常':'已禁用' }}</span>
        </button>
        <p v-if="error" role="alert">{{ error }}</p>
        <p v-else-if="busy" role="status">正在加载…</p>
        <p v-else-if="!rows.length" class="empty">暂无匹配成员</p>
        <button v-if="next" @click="load(true)">加载更多</button>
      </div>
    </section>
    <MemberDetails v-if="selected" ref="detail" :key="selected+':'+generation" :id="selected" @close="close"/>
    <section v-else class="panel empty" role="status">{{ notice || '选择成员，查看所属节点与管辖范围。' }}</section>
  </div>
</template>
