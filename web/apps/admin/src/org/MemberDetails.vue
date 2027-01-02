<script setup lang="ts">
import { computed, ref, shallowRef } from 'vue'
import Grants from './Grants.vue'
import type { Grant } from './policy'
import { can, liveWorkspace, OrgFailure, orgRequest, orgWaiting } from '../api'
import { active, label, trail, states, type OrgNode, type Page } from './model'
import { useChange } from './change'
import Review from './Review.vue'
import NodeBrowser from './NodeBrowser.vue'

type Group = 'belong_node_ids'|'manage_node_ids'
const groups = { belong_node_ids:'所属节点', manage_node_ids:'管辖节点' }
interface Access {
  membership_id:string; display_name:string; status:'ACTIVE'|'DISABLED'
  grants?:Grant[]
  affiliations:Record<Group,string[]>; policy_revision:number
}
const props = defineProps<{id:string}>()
const emit = defineEmits<{close:[message:string]}>()
const path = 'members/'+props.id
const adding = ref<Group>()
const selected = ref<Record<Group,string[]>>({belong_node_ids:[],manage_node_ids:[]})
const nodes = shallowRef(new Map<string,OrgNode>())
const grantReference = ref<string[]>([])

async function read(signal:AbortSignal) {
  const {data,policy} = await orgRequest<Access>(path+'/access',signal)
  if (data.membership_id!==props.id || data.policy_revision!==policy || !['ACTIVE','DISABLED'].includes(data.status)) throw new Error()
  const {belong_node_ids,manage_node_ids} = data.affiliations
  for (const group of [belong_node_ids,manage_node_ids]) {
    if (!Array.isArray(group) || group.length > 200 || new Set(group).size !== group.length) throw new Error()
  }
  const links = [...belong_node_ids,...manage_node_ids]
  const ids = can('org.read') ? [...new Set([...links,...(data.grants||[]).flatMap(g=>[...g.use_node_ids,...(g.assign_node_ids||[])])])] : []
  let waitMessage = ''
  const found = new Map<string,OrgNode>()
  for (let i=0; i<ids.length; i+=200) {
    const chunk = ids.slice(i,i+200)
    try {
      const result = await orgRequest<Page<OrgNode>>('nodes/batch',signal,'POST',{node_ids:chunk})
      if (result.policy !== policy) break
      for (const n of result.data.items) if (chunk.includes(n.id)) found.set(n.id,n)
    } catch (e) {
      signal.throwIfAborted()
      if (e instanceof OrgFailure && ([401,403,404].includes(e.status) || e.code==='ROLE_CONTEXT_CHANGED')) throw e
      if (e instanceof OrgFailure && e.retryAfter) waitMessage = e.message
      break
    }
  }
  return {data:{...data,found,waitMessage,missing:links.filter(id=>!found.has(id)).length},policy}
}
const { current:member,editable,busy,error,reference,preview,reload,submit,confirm } = useChange(props.id,read,data => {
  nodes.value = data.found
  selected.value = structuredClone(data.affiliations)
  adding.value = undefined
  if (data.status!=='ACTIVE' || !can('member.assign') || !can('org.read')) return 'readonly'
  return data.missing ? 'incomplete' : 'editable'
}, msg=>emit('close',msg),()=>emit('close','归属与管辖已保存'))

// reload 在每次读取开始时清空 member，含手动重载和冲突回读。
defineExpose({ status: computed(() => member.value?.status) })

function reloadGrants(lines:string[]=[], notice='角色授权已更新') {
  grantReference.value=lines
  reload(undefined,notice)
}

function blocked(n:OrgNode) {
  if (!adding.value || !editable.value || busy.value || preview.value || !active(n)) return true
  const ids = selected.value[adding.value]
  return ids.includes(n.id) || ids.length>=200
}
function add(n:OrgNode) {
  if (!adding.value || blocked(n)) return
  nodes.value.set(n.id,n)
  selected.value[adding.value].push(n.id)
}
function check() {
  if (!editable.value || member.value?.missing) return
  adding.value = undefined
  const change = {belong_node_ids:[...selected.value.belong_node_ids], manage_node_ids:[...selected.value.manage_node_ids]}
  const lines = (Object.keys(groups) as Group[]).map(group =>
    groups[group]+' · '+(change[group].map(id=>label(nodes.value.get(id)!)).join('、') || '无'))
  submit({path:path+'/affiliations',method:'PUT',preview:'AFFILIATIONS',change,reference:lines})
}
function visible(group:Group) {
  return selected.value[group].map(id=>nodes.value.get(id)).filter((n):n is OrgNode=>!!n)
}
</script>
<template>
  <section class="panel">
    <div class="bar"><h2>{{ member?.display_name || '成员详情' }}</h2>
      <button @click="emit('close','')">关闭详情</button></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="busy" role="status">正在处理…</p>
    <button v-if="!member && !busy" :disabled="orgWaiting" @click="reload()">重新加载</button>
    <template v-if="member">
      <p v-if="member.status==='DISABLED'" class="org-note">{{liveWorkspace && can('grant.revoke')?'成员已禁用，仍可撤销存量授权。':'成员已禁用，仅可查看现有关系。'}}</p>
      <div v-if="member.missing" role="alert">
        {{ member.missing }} 项关联节点未能完整回显，已暂停编辑。请重新加载或联系具备完整范围的管理员。
        {{ member.waitMessage }}
        <button :disabled="orgWaiting" @click="reload()">重新加载</button>
      </div>
      <Review :reference="reference" :impact="preview?.impact" @clear="reference=[]" @back="preview=undefined" @confirm="confirm"/>
      <fieldset :disabled="!editable || busy || orgWaiting || !!preview">
        <section v-for="(title,group) in groups" :key="group">
          <div class="bar"><h3>{{ title }}</h3>
            <button v-if="editable" :disabled="selected[group].length>=200"
              @click="adding=adding===group?undefined:group">{{ adding===group?'收起选择':'添加'+title }}</button>
          </div>
          <small>{{ group==='belong_node_ids'?'所属部门不自动包含下级门店。':'管辖范围包含所选节点及其下级。' }}</small>
          <div v-for="n in visible(group)" :key="n.id" class="org-row">
            <div><span class="org-code">{{ label(n) }}</span> <span v-if="!active(n)" class="warning">{{ states[n.effective_status] }}{{ editable?' · 可保留或移除':'' }}</span>
              <small>{{ trail(n) }}</small>
            </div>
            <button v-if="editable" :aria-label="'移除'+title+label(n)" @click="selected[group]=selected[group].filter(id=>id!==n.id)">移除</button>
          </div>
          <small v-if="!selected[group].length">未设置</small>
          <small v-if="selected[group].length>=200">已达 200 项上限</small>
          <NodeBrowser v-if="adding===group && editable" :blocked="blocked" @pick="add"/>
        </section>
        <footer v-if="editable && !preview"><button class="primary" @click="check">预览影响</button></footer>
      </fieldset>
      <template v-if="liveWorkspace && member.grants && !preview">
        <Review :reference="grantReference" @clear="grantReference=[]"/>
        <Grants :grants="member.grants" :nodes="member.found" :member="id"
          :disabled="member.status!=='ACTIVE'" @saved="reloadGrants()" @conflict="reloadGrants"/>
      </template>
    </template>
  </section>
</template>
