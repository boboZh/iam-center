<script setup lang="ts">
import { computed, onMounted, ref, shallowRef } from 'vue'
import { orgRequest, orgWaiting } from '../api'
import { usePage, type Page } from './model'
import { all, management, scopeHelp, scopes, usePolicy, type Product, type Detail, type Role, type Scope, type Domain, type Target } from './policy'
import Review from './Review.vue'
import Holders from './Holders.vue'

interface Permission {permission_code:string; name:string; module:string; clients:string[]; scope_kind:string; qualification:boolean; configurable:boolean}
interface Template extends Domain {template_id:string; name:string}
const products=ref<Product[]>([]), product=ref(''), filter=ref('')
const selected=shallowRef<Detail>(), editing=ref(false), name=ref(''), notice=ref('')
const openedId=ref(''), reference=ref<string[]>([])
const scope=ref<Scope>('ORG_SUBTREE'), codes=ref<string[]>([]), template=ref('')
const permissions=ref<Permission[]>([]), templates=ref<Template[]>([]), ready=ref(false)
const delegated=ref<Target[]>([]), candidates=ref<Role[]>([]), destination=ref('')
const tab=ref<'domain'|'holders'|'delegation'>('domain')
const {rows,next,busy:loading,error:loadError,load}=usePage<Role>(()=>'roles?'+(filter.value?'product_id='+filter.value:''))
const {busy,run,error,fail,submit,confirm,pending,recovery,retry,discard}=usePolicy(id=>{ load(); open(id,'已保存角色设置') },
  (lines,message)=>{ load(); open(selected.value?.id,message,lines) })
const delegationReady=ref(false)
const source=computed(()=>selected.value?.domains.find(d=>d.product_id===management))
const domain=computed(()=>selected.value?.domains.find(d=>d.product_id===product.value))
const hasHolders=ref(false)
const locked=computed(()=>selected.value?.kind==='BUILTIN')
const legacy=computed(()=>source.value?.scope_type==='SELF')
const options=computed(()=>(Object.keys(scopes) as Scope[]).filter(s=>s!=='SELF' || product.value!==management))
const available=computed(()=>permissions.value.filter(p=>{
  if (p.scope_kind==='TENANT') return scope.value==='TENANT'
  if (p.scope_kind==='REGION') return ['TENANT','ORG_SUBTREE'].includes(scope.value)
  return true
}))
const chosen=computed(()=>new Set(available.value.filter(p=>p.configurable).map(p=>p.permission_code)))
const destinations=computed(()=>products.value.filter(p=>p.product_id!==management))
function productName(id:string) { return products.value.find(p=>p.product_id===id)?.name || '已停订 · '+id.slice(0,8) }
function changeScope() { codes.value=codes.value.filter(c=>chosen.value.has(c)); template.value='' }
function applyTemplate() {
  const item=templates.value.find(t=>t.template_id===template.value)
  if (!item) return
  scope.value=item.scope_type
  codes.value=item.permission_codes.filter(c=>chosen.value.has(c))
  if (!name.value) name.value=item.name+'副本'
}
async function catalog(signal:AbortSignal) {
  ready.value=false
  hasHolders.value=false
  codes.value=[]; template.value=''; permissions.value=[]; templates.value=[]
  error.value=''
  scope.value=domain.value?.scope_type || 'ORG_SUBTREE'
  if (!product.value || !products.value.some(p=>p.product_id===product.value)) return
  const path='products/'+product.value+'/'
  const [list,standard,holders]=await Promise.all([
    all<Permission>(path+'permissions',signal),
    all<Template>(path+'templates',signal),
    selected.value && domain.value && !locked.value
      ? orgRequest<Page<unknown>>('roles/'+selected.value.id+'/holders?product_id='+product.value+'&limit=1',signal)
      : undefined
  ])
  signal.throwIfAborted()
  hasHolders.value=!!holders?.data.items.length
  permissions.value=list
  templates.value=standard
  codes.value=[...(domain.value?.permission_codes || [])]
  ready.value=true
}
function open(id='',message='',comparison?:string[]) {
  const previousProduct=comparison && product.value
  const reopenDelegation=comparison && tab.value==='delegation'
  openedId.value=id; reference.value=[]
  error.value=''; notice.value=message; pending.value=undefined; ready.value=false
  selected.value=undefined; tab.value='domain'; editing.value=false; name.value=''
  run(async signal=>{
    products.value=(await orgRequest<Page<Product>>('products',signal)).data.items
    if (id) {
      selected.value=(await orgRequest<Detail>('roles/'+id,signal)).data
      name.value=selected.value.name
    }
    editing.value=true
    reference.value=comparison || []
    product.value=previousProduct || selected.value?.domains[0]?.product_id || filter.value || products.value[0]?.product_id || ''
    await catalog(signal)
    signal.throwIfAborted()
    if (reopenDelegation && source.value && !legacy.value) delegation()
  },fail)
}
onMounted(()=>run(async signal=>{ products.value=(await orgRequest<Page<Product>>('products',signal)).data.items },fail))
function copy() {
  hasHolders.value=false
  openedId.value=''; reference.value=[]
  name.value=selected.value!.name+'副本'
  codes.value=codes.value.filter(c=>chosen.value.has(c))
  selected.value=undefined
  tab.value='domain'
  notice.value='复制当前产品权限，不复制持有人或委派。'
}
function save() {
  const item:Domain={product_id:product.value,scope_type:scope.value,permission_codes:codes.value}
  const role=selected.value
  const origin=role ? domain.value?.template_id : template.value
  if (origin) item.template_id=origin
  const lines=[name.value.trim()+' · '+productName(product.value)+' · '+scopes[scope.value], '权限 · '+(codes.value.join('、') || '无')]
  if (!role) return submit({path:'roles',method:'POST',body:{name:name.value.trim(),domains:[item]},reference:lines})
  submit({path:'roles/'+role.id+'/domains/'+product.value,method:'PUT',body:item,revision:role.revision,
    reference:lines,
    preview:{kind:'ROLE_DOMAIN',id:role.id,change:item}})
}
function status() {
  const role=selected.value!
  const body={status:role.status==='ACTIVE'?'DISABLED':'ACTIVE'}
  submit({path:'roles/'+role.id,method:'PATCH',body,revision:role.revision,preview:{kind:'ROLE_STATUS',id:role.id,change:body},
    reference:[(body.status==='ACTIVE'?'启用':'停用')+'角色 · '+role.name]})
}
function rename() {
  const role=selected.value!
  const body={name:name.value.trim()}
  submit({path:'roles/'+role.id,method:'PATCH',revision:role.revision,body,reference:['角色名称 · '+body.name]})
}
function delegation() {
  error.value=''
  delegated.value=[]
  delegationReady.value=false
  candidates.value=[]
  tab.value='delegation'
  destination.value=destinations.value[0]?.product_id || ''
  run(async signal=>{
    delegated.value=(await orgRequest<{assignable_roles:Target[]}>('roles/'+selected.value!.id+'/delegation',signal)).data.assignable_roles
    delegationReady.value=true
    await targets(signal)
  },fail)
}
async function targets(signal:AbortSignal) {
  candidates.value=[]
  if (!destination.value) return
  const list=await all<Role>('roles?product_id='+destination.value,signal)
  candidates.value=list.filter(r=>r.id!==selected.value?.id && r.status==='ACTIVE')
}
function matches(t:Target,id:string) {return t.product_id===destination.value && t.role_id===id}
function remove(target:Target) {
  delegated.value=delegated.value.filter(t=>t.role_id!==target.role_id || t.product_id!==target.product_id)
}
function toggle(id:string,event:Event) {
  const checkbox=event.target as HTMLInputElement
  checkbox.checked=delegated.value.some(t=>matches(t,id))
  error.value=''
  const target={role_id:id,product_id:destination.value}
  if (delegated.value.some(t=>matches(t,id))) return remove(target)
  run(async signal=>{
    const {data}=await orgRequest<Detail>('roles/'+id,signal)
    signal.throwIfAborted()
    const d=data.domains.find(d=>d.product_id===target.product_id)
    if (!d?.permission_codes.length || data.status!=='ACTIVE') {
      error.value='目标角色已停用或没有此产品的可用权限。'
    } else if (d.scope_type==='TENANT' && source.value?.scope_type!=='TENANT') {
      error.value='仅全企业管理角色可以委派全企业业务角色。'
    } else {
      delegated.value.push(target)
    }
  },fail)
}
function saveDelegation() {
  const role=selected.value!
  const body={assignable_roles:delegated.value}
  submit({path:'roles/'+role.id+'/delegation',method:'PUT',body,revision:role.revision,
    reference:['委派白名单 · '+delegated.value.length+' 项',...delegated.value.map(t=>productName(t.product_id)+' · '+t.role_id)],
    preview:{kind:'DELEGATION',id:role.id,change:body}})
}
</script>
<template>
  <div class="org-layout">
    <section class="panel">
      <div class="bar"><h2>企业角色</h2><button class="primary" :disabled="busy || !!recovery" @click="open()">新建角色</button></div>
      <label>产品筛选<select v-model="filter"><option value="">全部产品</option><option v-for="p in products" :key="p.product_id" :value="p.product_id">{{p.name}}</option></select></label>
      <div class="org-browser">
        <button v-for="r in rows" :key="r.id" class="org-item" :class="{chosen:selected?.id===r.id}" :disabled="busy || !!recovery" @click="open(r.id)">
          <span>{{r.name}}<small>{{r.kind==='BUILTIN'?'内置 · 只读':'自定义'}}</small></span>
          <span :class="r.status">{{r.status==='ACTIVE'?'启用':'停用'}}</span>
        </button>
        <p v-if="loadError" role="alert">{{loadError}}</p>
        <p v-else-if="loading">正在读取角色…</p><p v-else-if="!rows.length" class="empty">暂无角色</p>
        <button v-if="next" @click="load(true)">加载更多</button>
      </div>
    </section>
    <section class="panel">
      <p v-if="notice" class="org-note" role="status">{{notice}}</p>
      <p v-if="error" role="alert">{{error}} <button v-if="!recovery" @click="open(openedId)">重新读取</button></p>
      <div v-if="recovery" class="bar">
        <button :disabled="busy || orgWaiting" @click="retry">已核实，按原请求重试</button>
        <button :disabled="busy" @click="discard">放弃重试</button>
      </div>
      <p v-if="busy" role="status">正在读取或保存…</p>
      <template v-if="editing">
        <div class="bar"><h2>{{selected?.name || '新建角色'}}</h2>
          <button v-if="selected" @click="open(selected.id)">刷新</button></div>
        <Review :reference="reference" :impact="pending?.impact" @clear="reference=[]" @back="pending=undefined" @confirm="confirm"/>
        <fieldset :disabled="busy || !!recovery || !!pending || orgWaiting">
          <div v-if="selected" class="inline">
            <button :class="{primary:tab==='domain'}" @click="tab='domain'">产品权限</button>
            <button :class="{primary:tab==='holders'}" @click="tab='holders'">全企持有人</button>
            <button v-if="source && !legacy" :class="{primary:tab==='delegation'}" @click="delegation">委派白名单</button>
          </div>
          <Holders v-if="tab==='holders' && selected" :id="selected.id"/>
          <template v-else-if="tab==='delegation'">
            <p>仅允许向他人分配以下业务角色。{{source?.scope_type==='TENANT'?'':'非全企业管理角色禁止委派全企业角色。'}}</p>
            <label>目标产品<select v-model="destination" :disabled="!delegationReady" @change="run(targets,fail)">
              <option v-for="p in destinations" :value="p.product_id" :key="p.product_id">{{p.name}}</option>
            </select></label>
            <label v-for="r in candidates" :key="r.id" class="policy-option">
              <input type="checkbox" :checked="delegated.some(t=>matches(t,r.id))" @change="toggle(r.id,$event)">{{r.name}}
            </label>
            <p v-if="!candidates.length">当前产品没有可分配的角色。</p>
            <template v-for="t in delegated" :key="t.product_id+t.role_id">
              <button v-if="!products.some(p=>p.product_id===t.product_id) || (t.product_id===destination && !candidates.some(r=>r.id===t.role_id))"
                @click="remove(t)">移除 {{productName(t.product_id)}} · 角色 {{t.role_id.slice(0,8)}}</button>
            </template>
            <button v-if="!locked" :disabled="!delegationReady" class="primary" @click="saveDelegation">预览委派变更 · 已选 {{delegated.length}} 项</button>
          </template>
          <template v-else>
            <div v-if="!locked" class="inline"><label>角色名称<input v-model="name" maxlength="100" :disabled="legacy"></label>
              <button v-if="selected && !legacy" :disabled="!name.trim() || name.trim()===selected.name"
                @click="rename">保存名称</button>
              <button v-if="selected && (!legacy || selected.status==='ACTIVE')" @click="status">{{selected.status==='ACTIVE'?'停用角色':'启用角色'}}</button>
            </div>
            <p v-if="legacy" class="warning">原管理域“仅本人”已停止生效，请撤销存量授权或停用角色。</p>
            <small v-if="selected">已配置 · {{selected.domains.map(d=>productName(d.product_id)).join('、')}}</small>
            <label>产品域<select v-model="product" @change="run(catalog,fail)">
              <option v-for="p in products" :value="p.product_id" :key="p.product_id">{{p.name}}</option>
            </select></label>
            <template v-if="ready && !legacy">
              <button v-if="selected && domain" @click="copy">复制当前域为新角色</button>
              <label v-if="!selected && templates.length">从标准模板复制<select v-model="template" @change="applyTemplate">
                <option value="">自定义</option><option v-for="t in templates" :key="t.template_id" :value="t.template_id">{{t.name}}</option>
              </select></label>
              <label>范围策略<select v-model="scope" :disabled="locked || hasHolders" @change="changeScope">
                <option v-for="s in options" :value="s" :key="s">{{scopes[s]}}</option>
              </select></label>
              <small>{{scopeHelp[scope]}}</small>
              <small v-if="hasHolders">此产品域已有持有人。更换范围策略请复制为新角色，再重新授权。</small>
              <h3>可用权限 · 已选 {{codes.length}} 项</h3>
              <label v-for="p in available" :key="p.permission_code" class="policy-option">
                <input type="checkbox" v-model="codes" :value="p.permission_code" :disabled="locked || !p.configurable">
                <span>{{p.name}}<small>{{p.module}} · {{p.qualification?'候选资格':'操作'}} · {{p.clients.join(' / ')}}</small></span>
              </label>
              <p v-if="!available.length">当前范围暂无可用权限。</p>
              <label v-for="code in codes.filter(c=>!chosen.has(c))" :key="code" class="policy-option">
                <input type="checkbox" v-model="codes" :value="code" :disabled="locked">{{code}} · 已退役或不可配置
              </label>
              <button v-if="!locked" class="primary" :disabled="!name.trim() || (!domain && !codes.length) || codes.some(c=>!chosen.has(c))" @click="save">
                {{selected?'预览权限变更':'创建角色'}}
              </button>
            </template>
            <p v-else-if="!busy && !legacy">该产品未生效，无法新增配置。仍可停用角色或撤销授权。</p>
          </template>
        </fieldset>
      </template>
      <p v-else class="empty">选择角色查看权限和持有人，或从标准模板新建角色。</p>
    </section>
  </div>
</template>
<style scoped>
.policy-option {display:flex; align-items:center; gap:12px; border-bottom:1px solid #edf2f1; padding-bottom:9px}
.policy-option input {width:18px; min-height:18px; height:18px; flex:none; accent-color:#006e61}
</style>
