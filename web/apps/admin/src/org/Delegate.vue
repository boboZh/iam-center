<script setup lang="ts">
import { ref, shallowRef, onMounted, watch, onBeforeUnmount } from 'vue'
import { can, explain, Failure, orgWaiting, retryNotice, sessionNotice, writeIdentity, user, workspaceRequest, type WorkspaceState, type WorkspaceOption } from '../api'
import Organization from './Organization.vue'
import Relations from './Relations.vue'
import logo from '../../../portal/src/assets/wordmark.svg'

const step=ref<'wait'|'login'|'choose'|'active'|'retry'>('wait')
const busy=ref(false), sms=ref(false), phone=ref(''), secret=ref(''), error=ref('')
const choices=ref<WorkspaceOption[]>([]), context=ref(''), next=ref('')
const page=ref(''), remaining=ref(0)
let timer:number|undefined
const title=ref('')
interface Selection {
  body:{tenant_id:string; role_id?:string}
  label:string
  identity:ReturnType<typeof writeIdentity>
}
const recovery=shallowRef<Selection>()
function reset(message:string) {
  recovery.value=undefined
  step.value='retry'
  user.value=undefined
  choices.value=[]
  context.value=next.value=''
  secret.value=''
  error.value=message
}
watch(sessionNotice,v=>{ if (v) reset(v) },{flush:'sync'})
async function run(task:()=>Promise<void>) {
  if (busy.value) return
  busy.value=true
  error.value=''
  try { await task() }
  catch(e) {
    if (e instanceof Failure && e.code==='REAUTH_REQUIRED') reset('您的管理权限已变化，请重新验证本人身份。')
    else if (step.value==='wait' || e instanceof Failure && (e.status===409 || e.code==='SESSION_REVOKED')) reset(explain(e))
    else error.value=explain(e)
  } finally { busy.value=false }
}
function enter(state:WorkspaceState) {
  if (state.entry!=='DELEGATE' || !state.role_id || !state.role_name || !Array.isArray(state.available_actions)) throw new Error()
  user.value={entry:'tenant',role:'DELEGATE',display_name:state.role_name,tenant_name:state.tenant_name,
    tenant_id:state.tenant_id,role_id:state.role_id,context_version:state.context_version,available_actions:state.available_actions}
  title.value=state.tenant_name+' · '+state.role_name
  page.value=can('org.read')?'组织与门店':can('member.read')?'成员与授权':''
  step.value='active'
}
async function options(more=false) {
  const result=await workspaceRequest<{items:WorkspaceOption[]; context_version:string; next_cursor?:string}>(
    'workspace/choices'+(more?'?cursor='+encodeURIComponent(next.value):''))
  choices.value=more?[...choices.value,...result.items]:result.items
  context.value=result.context_version
  next.value=result.next_cursor || ''
  step.value='choose'
}
async function start(reauthenticate=false) {
  reset('')
  step.value='wait'
  sessionNotice.value=''
  const result=await workspaceRequest<{next:string}>('auth/workspace/start',reauthenticate?{reauthenticate:true}:{})
  if (result.next==='LOGIN') step.value='login'
  else await options()
}
async function restore() {
  sessionNotice.value=''
  try { enter(await workspaceRequest<WorkspaceState>('workspace')) }
  catch (e) {
    if (!(e instanceof Failure)) throw e
    if (e.status===404) await options()
    else if (e.code==='SESSION_REVOKED') await start()
    else throw e
  }
}
function login() {
  run(async()=>{
    try {
      await workspaceRequest('auth/workspace/login',{phone:phone.value,[sms.value?'code':'password']:secret.value})
      step.value='wait'
      await options()
    } finally { secret.value='' }
  })
}
function send() {
  run(async()=>{
    await workspaceRequest('auth/workspace/sms',{phone:phone.value})
    remaining.value=60
    timer=window.setInterval(()=>{ if (--remaining.value<=0) clearInterval(timer) },1000)
  })
}
function select(option:WorkspaceOption) {
  if (recovery.value || busy.value || orgWaiting.value) return
  switchWorkspace({
    body:{tenant_id:option.tenant_id,role_id:option.role_id},
    label:option.tenant_name+' · '+option.role_name,
    identity:writeIdentity(context.value)
  })
}
function switchWorkspace(command:Selection) {
  if (orgWaiting.value) return
  run(async()=>{
    const {body,identity}=command
    if (!identity.current() || context.value!==identity.context) return reset('登录或工作区已变化，请重新加载。')
    if (Date.now()>=identity.expires) return reset('回执保留期已过，请重新加载并核对当前工作区。')
    const retrying=!!recovery.value
    let receipt:WorkspaceState
    try {
      receipt=await workspaceRequest<WorkspaceState>('workspace',body,identity)
      if (receipt.tenant_id!==body.tenant_id || receipt.role_id!==body.role_id || !receipt.context_version) throw new Error()
      if (!retrying) return enter(receipt)
    } catch(e) {
      if (!identity.current()) return reset(sessionNotice.value || '登录已变化，请重新加载。')
      const notice=retryNotice(e,retrying)
      if (notice) {
        recovery.value=command
        error.value=notice
        return
      }
      recovery.value=undefined
      if (e instanceof Failure && (e.status===403 || (e.status===401 && e.code!=='REAUTH_REQUIRED'))) return reset(explain(e))
      throw e
    }
    // 原键重试返回的是历史回执。写入已确认，回读失败时只需重新加载。
    recovery.value=undefined
    step.value='wait'
    const current=await workspaceRequest<WorkspaceState>('workspace')
    if (!identity.current() || current.tenant_id!==receipt.tenant_id || current.role_id!==receipt.role_id
        || current.context_version!==receipt.context_version) {
      return reset('登录或工作区已变化，请重新加载并核对当前工作区。')
    }
    enter(current)
  })
}
function discard() {
  reset('')
  run(restore)
}
function restoreHistory(e:PageTransitionEvent) { if (e.persisted) location.reload() }
onMounted(()=>{ window.addEventListener('pageshow',restoreHistory); run(restore) })
onBeforeUnmount(()=>{ clearInterval(timer); window.removeEventListener('pageshow',restoreHistory) })
</script>
<template>
  <main v-if="step!=='active'" class="landing">
    <section class="entry">
      <div class="brand"><img :src="logo" alt="青楚">受委派工作区</div>
      <p v-if="error" role="alert">{{error}}</p>
      <p v-if="step==='wait'" role="status">正在读取工作区…</p>
      <template v-if="step==='login'">
        <h1>验证本人身份</h1><p>使用受委派的个人账号登录。</p>
        <form @submit.prevent="login"><fieldset :disabled="busy">
          <label>手机号<input type="tel" required autocomplete="username" pattern="1[0-9]{10}" v-model.trim="phone" @input="secret=''"></label>
          <template v-if="sms">
            <label>短信验证码<input v-model="secret" autocomplete="one-time-code" inputmode="numeric" required pattern="[0-9]{6}"></label>
            <button type="button" :disabled="remaining>0 || !/^1\d{10}$/.test(phone)" @click="send">{{remaining?remaining+' 秒后重发':'发送验证码'}}</button>
          </template>
          <label v-else>密码<input type="password" autocomplete="current-password" required v-model="secret"></label>
          <button class="primary">登录</button>
          <button type="button" @click="sms=!sms; secret=''; error=''">{{sms?'密码登录':'短信登录'}}</button>
        </fieldset></form>
      </template>
      <template v-if="step==='choose'">
        <h1>选择企业与管理角色</h1>
        <template v-if="recovery">
          <p>{{recovery.label}}</p>
          <button :disabled="busy || orgWaiting" @click="switchWorkspace(recovery)">已核实，按原请求重试</button>
          <button :disabled="busy" @click="discard">放弃重试并重新加载</button>
        </template>
        <template v-else>
          <p v-if="!choices.length">当前账号暂无有效委派，请联系企业管理员。</p>
          <button v-for="option in choices" class="choice" :key="option.tenant_id+option.role_id" :disabled="busy || orgWaiting" @click="select(option)">
            <span>{{option.tenant_name}}<small>{{option.role_name}}</small></span> ›
          </button>
          <button v-if="user" :disabled="busy" @click="run(restore)">返回当前工作区</button>
          <button v-if="next" :disabled="busy" @click="run(()=>options(true))">加载更多</button>
        </template>
      </template>
      <footer v-if="step==='retry' || step==='choose'">
        <button v-if="step==='retry'" :disabled="busy" @click="run(restore)">重新加载</button>
        <button :disabled="busy" @click="run(()=>start(true))">{{step==='retry'?'重新登录':'切换账号'}}</button>
      </footer>
    </section>
  </main>
  <main v-else class="delegate" :key="user?.context_version">
    <header><div class="brand"><img :src="logo" alt="青楚">{{title}}</div>
      <button class="identity" :disabled="busy" @click="run(()=>options())">切换工作区</button>
    </header>
    <p v-if="error" role="alert">{{error}}</p>
    <div class="bar">
      <button v-if="can('org.read')" :class="{primary:page==='组织与门店'}" @click="page='组织与门店'">组织与门店</button>
      <button v-if="can('member.read')" :class="{primary:page==='成员与授权'}" @click="page='成员与授权'">成员与授权</button>
    </div>
    <Organization v-if="page==='组织与门店'"/>
    <Relations v-else-if="page==='成员与授权'"/>
    <p v-else class="panel">当前角色没有可用的组织或成员查看权限。</p>
  </main>
</template>
<style scoped>
.delegate { margin:auto; max-width:1480px; padding:0 clamp(14px,3vw,48px) 40px }
header .brand { margin:0; min-width:0 }
.identity { flex:none }
</style>
