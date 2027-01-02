<script setup lang="ts">
import { ref, computed } from 'vue'
import { orgRequest, orgWaiting, can } from '../api'
import { active, kinds, stages, states, label, trail, type OrgNode } from './model'
import { useChange } from './change'
import NodeBrowser from './NodeBrowser.vue'
import Review from './Review.vue'

const props = defineProps<{id:string}>()
const emit = defineEmits<{close:[message:string]; saved:[id:string]; page:[items:OrgNode[]]}>()
const path = 'nodes/'+props.id
type Mode = 'details'|'edit'|'create'|'move'|'status'
const mode = ref<Mode>('details')
const kind = ref<OrgNode['kind']>('STORE')
const target = ref<OrgNode>()
const status = ref<OrgNode['status']>()
const fields = ref(profile())
function profile(n?:OrgNode) {
  const lifecycle_stage:keyof typeof stages | '' = n?.lifecycle_stage ?? ''
  return {name:n?.name ?? '', store_code:n?.store_code ?? '', lifecycle_stage,
    address:n?.address ?? '', planned_opening_date:n?.planned_opening_date ?? '', actual_opening_date:n?.actual_opening_date ?? ''}
}
function reset(n:OrgNode) {
  if (n.id !== props.id || !Number.isSafeInteger(n.revision) || n.revision < 1) throw new Error()
  fields.value = profile(n)
  kind.value = n.kind
  target.value = undefined
  status.value = undefined
  mode.value = 'details'
  return n.status === 'ARCHIVED' ? 'readonly' as const : 'editable' as const
}
const {current:node,editable,busy,error,reference,preview,reload,submit,confirm,
  recovery,inspectCreation,retryCreation} = useChange(props.id,
  signal => orgRequest<OrgNode>(path,signal), (data,comparing) => {
    const previous = mode.value
    const state = reset(data)
    if (comparing && previous !== 'create') mode.value = previous
    return state
  },msg => emit('close',msg),r => emit('saved',r.resource_id))

function start(action:Mode, type?:OrgNode['kind']) {
  if (!node.value) return
  reset(node.value)
  mode.value = action
  if (type) { kind.value = type; fields.value = profile() }
  if (action === 'details') reference.value = []
  error.value = ''
}
const store = computed(() => kind.value === 'STORE')
const canParent = (n:OrgNode) => active(n) && n.kind !== 'STORE'
function invalidParent(n:OrgNode) {
  return !canParent(n) || n.id === props.id || n.id === node.value?.parent_id ||
    !!n.ancestor_path?.some(a => a.id === props.id)
}
function save() {
  const n = node.value
  if (!n || !editable.value) return
  const patch = {method:'PATCH' as const,path,revision:n.revision}
  if (mode.value === 'move') {
    const dest = target.value
    if (!dest || invalidParent(dest)) return
    return submit({...patch, preview:'NODE',change:{parent_id:dest.id},reference:['调至 '+[trail(dest),label(dest)].filter(Boolean).join(' / ')]})
  }
  if (mode.value === 'status') {
    if (!status.value || n.kind === 'HQ') return
    return submit({...patch, preview:'NODE',change:{status:status.value},reference:['变更为'+states[status.value]]})
  }
  const f = fields.value
  const name = f.name.trim()
  const code = f.store_code.trim()
  if (!name || (store.value && (!code || !f.lifecycle_stage))) {
    error.value = '请填写名称，门店还需编码与经营阶段。'
    return
  }
  const change = store.value ? {name,store_code:code,lifecycle_stage:f.lifecycle_stage,
    address:f.address.trim() || null,planned_opening_date:f.planned_opening_date || null,
    actual_opening_date:f.actual_opening_date || null} : {name}
  const original = ['名称 · '+name]
  if (store.value && f.lifecycle_stage) original.push('编码 · '+code,'经营阶段 · '+stages[f.lifecycle_stage],
    '地址 · '+(f.address || '空'),'预计开业 · '+(f.planned_opening_date || '空'),'实际开业 · '+(f.actual_opening_date || '空'))
  if (mode.value === 'create') {
    const query = new URLSearchParams({parent_id:n.id,kind:kind.value,query:store.value ? code : name})
    submit({method:'POST',path:'nodes',change:{...change,kind:kind.value,parent_id:n.id},reference:original,
      creation:{key:crypto.randomUUID(),started:Date.now(),query:query.toString()}})
  }
  else if (mode.value === 'edit') {
    // 不触碰未编辑的可选字段，尤其是原始地址中的空白。
    const before = profile(n)
    const patchFields = Object.fromEntries(Object.entries(change).filter(([key]) =>
      fields.value[key as keyof typeof before] !== before[key as keyof typeof before]))
    if (!Object.keys(patchFields).length) { error.value = '资料没有变化。'; return }
    submit({...patch,change:patchFields,reference:original})
  }
}
</script>
<template>
  <section class="panel">
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="busy" role="status">正在处理…</p>
    <button v-if="!node && !busy" :disabled="orgWaiting" @click="reload()">重新加载</button>
    <template v-if="node">
      <small>{{ trail(node) || kinds[node.kind] }}</small>
      <div class="bar"><h2 class="org-code">{{ label(node) }}</h2>
        <span :class="active(node)?'ACTIVE':'DISABLED'">{{ states[node.effective_status] }}</span>
      </div>
      <small v-if="node.status!==node.effective_status">自身{{ states[node.status] }}，当前受上级状态影响</small>
      <Review :reference="reference" :impact="preview?.impact" @clear="reference=[]" @back="preview=undefined" @confirm="confirm"/>
      <section v-if="recovery" class="org-note">
        <p role="alert">{{ recovery.notice }}</p>
        <template v-if="recovery.matches">
          <strong>当前上级下的匹配项</strong>
          <p v-for="item in recovery.matches.items" :key="item.id" class="org-code">{{ label(item) }}</p>
          <p v-if="!recovery.matches.items.length">暂未查到匹配项</p>
          <small v-if="recovery.matches.next_cursor">仅显示首批匹配项。</small>
          <p>请结合审计记录核实。仅在需要重试时，使用原请求和原幂等键。</p>
          <button :disabled="busy || orgWaiting" @click="retryCreation">已核实，按原请求重试</button>
        </template>
        <button :disabled="busy || orgWaiting" @click="inspectCreation">重新核实</button>
      </section>
      <fieldset :disabled="busy || orgWaiting || !!preview || !editable">
        <template v-if="mode==='details'">
          <dl v-if="node.lifecycle_stage" class="org-facts">
            <dt>经营阶段</dt><dd>{{ stages[node.lifecycle_stage] }}</dd>
            <dt>预计开业日期</dt><dd>{{ node.planned_opening_date || '未填写' }}</dd>
            <dt>实际开业日期</dt><dd>{{ node.actual_opening_date || '未填写' }}</dd>
            <dt>地址</dt><dd>{{ node.address || '未填写' }}</dd>
          </dl>
          <div v-if="editable" class="inline">
            <template v-if="canParent(node) && can('org.create')">
              <button class="primary" @click="start('create','STORE')">新建门店</button>
              <button @click="start('create','REGION')">新建下级组织</button>
            </template>
            <button v-if="can('org.update')" @click="start('edit')">编辑资料</button>
            <template v-if="node.kind!=='HQ'">
              <button v-if="can('org.move')" @click="start('move')">调区</button>
              <button v-if="can('org.status')" @click="start('status')">启停与归档</button>
            </template>
          </div>
          <small v-else>已归档，仅可查看</small>
        </template>
        <template v-else-if="mode==='move'">
          <h3>选择新上级</h3>
          <NodeBrowser :blocked="invalidParent" :selected="target?.id" @pick="target=$event"
            @page="emit('page',$event)"/>
          <strong v-if="target">调至 {{ trail(target) }} / {{ label(target) }}</strong>
        </template>
        <label v-else-if="mode==='status'">变更状态
          <select aria-label="变更状态" v-model="status"><option disabled :value="undefined">请选择状态</option>
            <option v-if="node.status==='ACTIVE'" value="DISABLED">停用</option>
            <option v-else value="ACTIVE">启用</option>
            <option value="ARCHIVED">归档（不可恢复）</option>
          </select>
        </label>
        <form v-else @submit.prevent="save">
          <fieldset>
            <h3>{{ mode==='create' ? '新建'+(store?'门店':'下级组织') : '编辑资料' }}</h3>
            <label v-if="mode==='create' && !store">组织类型
              <select v-model="kind"><option value="REGION">大区</option><option value="AREA">片区</option><option value="DEPARTMENT">部门</option></select>
            </label>
            <label>名称<input v-model="fields.name" required maxlength="100"></label>
            <template v-if="store">
              <label>门店编码<input v-model="fields.store_code" required maxlength="64"></label>
              <label>经营阶段<select aria-label="经营阶段" v-model="fields.lifecycle_stage" required>
                <option disabled value="">请选择经营阶段</option>
                <option v-for="(text,key) in stages" :key="key" :value="key">{{ text }}</option>
              </select></label>
              <div class="org-dates">
                <label>预计开业日期<input type="date" v-model="fields.planned_opening_date"></label>
                <label>实际开业日期<input type="date" v-model="fields.actual_opening_date"></label>
              </div>
              <label>地址<input v-model="fields.address" maxlength="500"></label>
              <small>日期和地址可留空或清空。日期变化不会自动切换经营阶段。</small>
            </template>
          </fieldset>
          <footer v-if="!recovery"><button type="button" @click="start('details')">取消</button>
            <button class="primary">{{ mode==='create'?'确认创建':'保存资料' }}</button></footer>
        </form>
        <footer v-if="(mode==='move'||mode==='status') && !preview">
          <button @click="start('details')">取消</button>
          <button class="primary" :disabled="!target && !status" @click="save">预览影响</button>
        </footer>
      </fieldset>
      <button v-if="!busy && !preview" @click="emit('close','')">关闭详情</button>
    </template>
  </section>
</template>
