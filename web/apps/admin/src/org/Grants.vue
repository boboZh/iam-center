<script setup lang="ts">
import { computed, ref, onMounted } from 'vue'
import { can, orgRequest, orgWaiting, user } from '../api'
import { active, label, type OrgNode, type Page } from './model'
import { all, management, scopes, scopeHelp, usePolicy, type Role, type Grant, type Domain, type Detail, type Product } from './policy'
import NodeBrowser from './NodeBrowser.vue'
import Review from './Review.vue'

const props=defineProps<{member:string; grants:Grant[]; disabled:boolean; nodes:Map<string,OrgNode>}>()
const emit=defineEmits<{saved:[]; conflict:[reference:string[],notice:string]}>()
const {busy,run,error,fail,pending,submit,confirm,recovery,retry,discard}=usePolicy(()=>emit('saved'),
  (lines,notice)=>emit('conflict',lines,notice))
const products=ref<Product[]>([]), roles=ref<Role[]>([]), role=ref<Detail>()
const selected=ref<Grant>(), editing=ref(false)
const product=ref(''), roleId=ref('')
const use=ref<string[]>([]), assign=ref<string[]>([])
const labels=ref(new Map<string,string>())
const adding=ref<'use'|'assign'>()
const domains=computed(()=>role.value?.domains.filter(d=>products.value.some(p=>p.product_id===d.product_id)
  && d.permission_codes.length && (d.product_id!==management || (user.value?.role==='TENANT_ADMIN' && d.scope_type!=='SELF'))) || [])
const domain=computed(()=>domains.value.find(d=>d.product_id===product.value))
const choices=computed(()=>roles.value.filter(r=>r.status==='ACTIVE' && r.id!==user.value?.role_id))
function productName(id:string) {return products.value.find(p=>p.product_id===id)?.name || '已停订 · '+id.slice(0,8)}
function nodeName(id:string) {
  const node=props.nodes.get(id)
  return labels.value.get(id) || (node ? label(node) : '节点 '+id.slice(0,8))
}
function roleName(id:string) {return roles.value.find(r=>r.id===id)?.name || '角色 '+id.slice(0,8)}
onMounted(()=>run(async signal=>{
  products.value=(await orgRequest<Page<Product>>('products',signal)).data.items
  if (can('role.read')) roles.value=await all<Role>('roles',signal)
},fail))
function edit(g?:Grant) {
  selected.value=g; editing.value=true; error.value=''; pending.value=undefined
  roleId.value=g?.role_id || ''
  role.value=undefined
  product.value=''
  reset()
  if (g) loadRole()
}
function reset() {use.value=[]; assign.value=[]; adding.value=undefined}
function loadRole() {
  role.value=undefined; product.value=''; reset()
  if (!roleId.value) return
  run(async signal=>{
    role.value=(await orgRequest<Detail>('roles/'+roleId.value,signal)).data
    product.value=selected.value?.product_id || domains.value[0]?.product_id || ''
    use.value=[...(selected.value?.use_node_ids || [])]
    assign.value=[...(selected.value?.assign_node_ids || [])]
  },fail)
}
function blocked(node:OrgNode) {
  if (!active(node) || !adding.value) return true
  const ids=adding.value==='use'?use.value:assign.value
  return ids.includes(node.id) || ids.length>=200 || (adding.value==='use' && domain.value?.scope_type!=='ORG_SUBTREE' && node.kind!=='STORE')
}
function add(node:OrgNode) {
  if (blocked(node)) return
  labels.value.set(node.id,label(node))
  const ids=adding.value==='use'?use.value:assign.value
  ids.push(node.id)
}
function save(d:Domain) {
  const grant=selected.value
  const nodes={use_node_ids:use.value,...(d.product_id===management?{assign_node_ids:assign.value}:{})}
  const change=grant ? nodes : {...nodes,role_id:roleId.value,product_id:product.value}
  const reference=[roleName(roleId.value)+' · '+productName(product.value), '使用范围 · '+(use.value.map(nodeName).join('、') || '未指定')]
  if (d.product_id===management) reference.push('可分配范围 · '+(assign.value.map(nodeName).join('、') || '未指定'))
  submit({path:grant?'grants/'+grant.id:'members/'+props.member+'/grants',method:grant?'PUT':'POST',
    body:change,reference,revision:grant?.revision,preview:{kind:grant?'GRANT_UPDATE':'GRANT_CREATE',id:grant?.id||props.member,change}})
}
function revoke(g:Grant) {
  editing.value=false
  selected.value=g
  submit({path:'grants/'+g.id+'/revoke',method:'POST',revision:g.revision,
    reference:['撤销 · '+roleName(g.role_id)+' · '+productName(g.product_id)],
    preview:{kind:'GRANT_REVOKE',id:g.id,change:{revoke:true}}})
}
</script>
<template>
  <section class="grants">
    <div class="bar"><h3>角色授权 · {{grants.length}}</h3>
      <button v-if="!disabled && can('grant.assign') && can('role.read')" :disabled="busy || !!recovery || !!pending || grants.length>=200" @click="edit()">新增授权</button>
    </div>
    <p v-if="error" role="alert">{{error}}</p>
    <div v-if="recovery" class="bar">
      <button :disabled="busy || orgWaiting" @click="retry">已核实，按原请求重试</button>
      <button :disabled="busy" @click="discard">放弃重试</button>
    </div>
    <p v-if="busy" role="status">正在处理授权…</p>
    <p v-if="pending && selected">{{pending.cmd.preview?.kind==='GRANT_REVOKE'?'撤销':'编辑'}} · {{roleName(selected.role_id)}} · {{productName(selected.product_id)}}</p>
    <Review :reference="[]" :impact="pending?.impact" @back="pending=undefined" @confirm="confirm"/>
    <fieldset :disabled="busy || !!recovery || !!pending || orgWaiting">
      <template v-if="!editing">
        <div v-for="g in grants" :key="g.id" class="org-row">
          <span>{{roleName(g.role_id)}}<small>{{productName(g.product_id)}}</small>
            <small v-if="g.use_node_ids.length">使用 · {{g.use_node_ids.map(nodeName).join('、')}}</small>
            <small v-if="g.assign_node_ids?.length">分配 · {{g.assign_node_ids.map(nodeName).join('、')}}</small>
          </span>
          <button v-if="!disabled && can('grant.assign') && can('role.read') && products.some(p=>p.product_id===g.product_id)" @click="edit(g)">编辑范围</button>
          <button v-if="can('grant.revoke')" @click="revoke(g)">撤销</button>
        </div>
        <small v-if="!grants.length">暂无可见授权</small>
      </template>
      <template v-else>
        <label>分配角色<select v-model="roleId" :disabled="!!selected" @change="loadRole">
          <option value="">请选择角色</option>
          <option v-for="r in choices" :key="r.id" :value="r.id">{{r.name}}</option>
        </select></label>
        <label v-if="role && domains.length">生效产品<select v-model="product" :disabled="!!selected" @change="reset">
          <option v-for="d in domains" :key="d.product_id" :value="d.product_id">{{productName(d.product_id)}}</option>
        </select></label>
        <p v-if="role && !domain" class="warning">此角色当前没有可分配的有效产品权限。</p>
        <template v-if="domain">
          <small>{{scopes[domain.scope_type]}} · {{scopeHelp[domain.scope_type]}}</small>
          <section v-if="domain.scope_type!=='TENANT'">
            <h3>使用范围</h3>
            <button v-for="id in use" :key="id" @click="use=use.filter(n=>n!==id)">移除 {{nodeName(id)}}</button>
            <button v-if="can('org.read')" @click="adding=adding==='use'?undefined:'use'">{{adding==='use'?'收起选择':'选择使用节点'}}</button>
          </section>
          <section v-if="product===management">
            <h3>可分配范围</h3>
            <small>{{domain.scope_type==='TENANT'?'留空表示全企业。':'至少选择一个分配节点。'}}</small>
            <button v-for="id in assign" :key="id" @click="assign=assign.filter(n=>n!==id)">移除 {{nodeName(id)}}</button>
            <button @click="adding=adding==='assign'?undefined:'assign'">{{adding==='assign'?'收起选择':'选择分配节点'}}</button>
          </section>
          <NodeBrowser v-if="adding" :blocked="blocked" @pick="add"/>
        </template>
        <footer><button @click="editing=false">取消</button>
          <button v-if="domain" class="primary" :disabled="domain.scope_type==='ASSIGNED_STORES' && !use.length || product===management && domain.scope_type!=='TENANT' && !assign.length" @click="save(domain)">预览授权影响</button>
        </footer>
      </template>
    </fieldset>
  </section>
</template>
<style scoped>.grants {border-top:1px solid #dce7e4; padding-top:18px; margin-top:20px}.grants .org-row {flex-wrap:wrap}.org-row span {flex:1; min-width:110px}</style>
