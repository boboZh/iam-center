import { computed, shallowRef, watch } from 'vue'

export const roles = {
  PLATFORM_SUPER_ADMIN: '平台超级管理员', PLATFORM_ADMIN: '平台管理员',
  PLATFORM_AUDITOR: '平台审计员', TENANT_ADMIN: '租户管理员', DELEGATE: '受委派个人',
}
export type Entry = 'platform' | 'tenant'
export interface Session {
  entry: Entry
  role: keyof typeof roles
  display_name: string
  tenant_id: string | null
  tenant_name: string | null
  context_version?: string
  available_actions?: string[]
  role_id?: string
}
export const user = shallowRef<Session>()
let csrf = ''
export const sessionNotice = shallowRef('')

// 同源标签页只传失效通知，不共享会话数据或令牌。
const channelName = 'iam-admin-session'
const channel = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel(channelName)
type SessionEvent = 'invalidate' | 'logout-unconfirmed'
function invalidate(event: SessionEvent) {
  sessionNotice.value = event === 'logout-unconfirmed'
    ? '未能确认其他页面的退出结果，请重新加载并核实登录状态。'
    : '登录已失效，请重新加载后登录。'
  csrf = ''
  user.value = undefined
}
if (channel) {
  channel.onmessage = event => invalidate(event.data)
} else {
  window.addEventListener('storage', event => {
    if (event.key === channelName && event.newValue) {
      invalidate(event.newValue.startsWith('logout-unconfirmed:') ? 'logout-unconfirmed' : 'invalidate')
    }
  })
}
function notifyOtherTabs(event: SessionEvent) {
  if (channel) channel.postMessage(event)
  else {
    try { localStorage.setItem(channelName, event + ':' + Date.now()) }
    catch { /* 浏览器禁用存储时，仍须完成当前页退出。 */ }
  }
}

export class Failure extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(message) }
}

export function explain(error: unknown) {
  return error instanceof Failure ? error.message : '无法确认请求结果，请检查网络并刷新页面。'
}

async function request(path: string, method = 'GET', body?: unknown) {
  const headers = new Headers({ Accept: 'application/json' })
  if (method !== 'GET') {
    if (!csrf) throw new Failure(403, 'CSRF', '请刷新页面后重试。')
    headers.set('X-CSRF-Token', csrf)
  }
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  const response = await fetch('/bff/admin/' + path, {
    method, headers, body: JSON.stringify(body), mode: 'same-origin', credentials: 'same-origin',
    cache: 'no-store', redirect: 'error', referrerPolicy: 'strict-origin',
  })
  if (!response.ok) {
    const { code, message } = (await response.json().catch(() => null)) ?? {}
    if (response.status === 401) {
      // 退出操作统一在 finally 通知，避免把结果未知误报为已退出。
      if (path !== 'logout' && path !== 'logout-all') {
        invalidate('invalidate')
        notifyOtherTabs('invalidate')
      }
      throw new Failure(401, code, '登录已失效，请重新登录。')
    }
    const seconds = response.headers.get('Retry-After')
    if (response.status === 429 && seconds && /^\d+$/.test(seconds)) {
      throw new Failure(429, code, '操作过于频繁，请在 ' + seconds + ' 秒后重试。')
    }
    throw new Failure(response.status, code, message || '服务暂时不可用，请稍后重试。')
  }
  return response
}

export async function initialize() {
  const response = await request('session')
  const data = await response.json()
  if (sessionNotice.value) throw new Failure(401, 'SESSION_CHANGED', sessionNotice.value)
  const token = response.headers.get('X-CSRF-Token')
  if (!token || typeof data.authenticated !== 'boolean') throw new Error()
  if (data.authenticated) {
    const valid = data.entry === 'platform'
      ? ['PLATFORM_ADMIN','PLATFORM_SUPER_ADMIN','PLATFORM_AUDITOR'].includes(data.role) && data.tenant_id == null
      : data.entry === 'tenant' && data.role === 'TENANT_ADMIN' && data.tenant_id && data.tenant_name
    if (!valid) throw new Failure(403, 'SCOPE', '无法确认管理权限，请重新加载。')
  }
  csrf = token
  if (data.authenticated && response.headers.get('X-IAM-Workspace') === 'TENANT_ADMIN') {
    const state = await workspaceRequest<WorkspaceState>('workspace')
    if (state.entry !== 'TENANT_ADMIN' || state.tenant_id !== data.tenant_id || sessionNotice.value) throw new Error()
    data.context_version = state.context_version
    data.available_actions = state.available_actions
  }
  user.value = data.authenticated ? data : undefined
}

function navigate(value: string, path: string) {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.pathname !== path) throw new Error()
  location.assign(url.href)
}

export async function login(entry: Entry) {
  const result = await request('login', 'POST', { entry })
  notifyOtherTabs('invalidate')
  navigate((await result.json()).authorize, '/oauth2/authorize')
}

export async function logout(all: boolean) {
  let event: SessionEvent = 'logout-unconfirmed'
  try {
    const response = await request(all ? 'logout-all' : 'logout', 'POST')
    if (all) {
      if (response.status !== 204) throw new Error()
    } else {
      navigate((await response.json()).redirect, '/logout')
    }
    event = 'invalidate'
  } finally {
    // BFF 在上游失败时也可能已清理 Cookie。所有页面都应立即移除凭证。
    invalidate(event)
    notifyOtherTabs(event)
  }
}

export async function api<T = void>(path: string, method = 'GET', body?: unknown): Promise<T> {
  if (!user.value) throw new Error()
  const response = await request('api/admin/' + path, method, body)
  if (response.status === 204) return undefined as T
  return response.json()
}

export type Status = 'ACTIVE' | 'DISABLED'
export interface Tenant { tenant_id:string; tenant_code:string; tenant_name:string; status:Status }
export interface Page<T> { items:T[]; total:number; page:number; size:number }
export interface Credential { username:string; initial_password:string }
export interface Product {
  product_id:string; product_code:string; product_name:string; status:Status
  default_web_client_id?:string; entry_url?:string
}

export async function allPages<T>(path:string) {
  const rows:T[] = []
  for (let page=1; ; page++) {
    const data = await api<Page<T>>(path + '?size=100&page=' + page)
    rows.push(...data.items)
    if (!data.items.length || rows.length >= data.total) return rows
  }
}

export function phoneNumber(value:string) {
  return value.replace(/\s/g,'').replace(/^\+86/,'')
}

export async function invitationProducts(): Promise<Product[]> {
  if (user.value?.role !== 'TENANT_ADMIN') throw new Error()
  return (await request('invitation-products')).json()
}

export interface AdminMembership {
  membership_id: string
  membership_version: number
  admin_candidate: boolean
  account_id: string
  member_name: string | null
  display_name: string
  phone_masked: string | null
  member_status: Status | 'REMOVED'
  iam_role: 'TENANT_ADMIN' | 'MEMBER'
  joined_at: number
}


export interface WorkspaceOption {
  tenant_id:string; tenant_name:string; entry:'TENANT_ADMIN'|'DELEGATE'; role_id?:string; role_name?:string
}
export interface WorkspaceState extends WorkspaceOption { context_version:string; available_actions:string[] }

// 重试仅限本页、原会话和原工作区。首次选择前尚无 user，此时由会话对应的 CSRF 令牌区分身份。
export function writeIdentity(context:string) {
  const actor=user.value, token=csrf
  return {
    context, key:crypto.randomUUID(), expires:Date.now()+24*60*60*1000,
    current:()=>user.value===actor && csrf===token && !sessionNotice.value
  }
}
export function retryNotice(e:unknown,retrying:boolean) {
  // 限流只说明本次重试未执行，无法判定原操作是否成功。
  if (e instanceof Failure && e.status<500 && !(retrying && e.status===429)) return
  const id=e instanceof OrgFailure && e.requestId ? ' 请求编号 '+e.requestId : ''
  return '操作结果未确认，请先核对最新状态及审计记录。'+id+(orgWaiting.value ? ' '+explain(e) : '')
}

export async function workspaceRequest<T>(path:string, body?:object, selection?:ReturnType<typeof writeIdentity>) {
  const headers = new Headers({Accept:'application/json'})
  if (body) {
    headers.set('Content-Type','application/json')
    if (csrf) headers.set('X-CSRF-Token',csrf)
    if (selection) {
      headers.set('X-Context-Version',selection.context)
      headers.set('Idempotency-Key',selection.key)
    }
  }
  const auth = path.startsWith('auth/')
  const response = await fetch((auth?'/api/':'/api/v2/')+path,{
    method:body ? (auth?'POST':'PUT') : 'GET', headers, body:JSON.stringify(body),cache:'no-store',
    credentials:'same-origin', mode:'same-origin',redirect:'error',referrerPolicy:'no-referrer'
  })
  const data = await response.json().catch(()=>null)
  if (sessionNotice.value) throw new Failure(401,'SESSION_CHANGED',sessionNotice.value)
  if (!response.ok) {
    const wait = Number(response.headers.get('Retry-After') ?? data?.retry_after)
    if (selection && [429,503].includes(response.status) && Number.isInteger(wait) && wait>0) {
      throw defer(response.status,data?.code,wait,data?.request_id)
    }
    throw new OrgFailure(response.status,data?.code,data?.message || '工作区暂不可用，请稍后重试。',data?.request_id)
  }
  csrf = response.headers.get('X-CSRF-Token') || csrf
  return data as T
}

export function can(action:string) {
  return user.value?.role==='TENANT_ADMIN' || !!user.value?.available_actions?.includes(action)
}
export const liveWorkspace = computed(()=>!!user.value?.available_actions)

export const orgAvailable = computed(() =>
  (liveWorkspace.value || (import.meta.env.MODE === 'org-fixture' && location.origin === 'https://org.iam.test'))
  && user.value?.entry === 'tenant' && ['TENANT_ADMIN','DELEGATE'].includes(user.value.role)
  && /^[1-9]\d{0,18}$/.test(user.value.context_version ?? ''))

export class OrgFailure extends Failure {
  constructor(status:number, code:string, message:string, readonly requestId?:string, readonly retryAfter?:number) {
    super(status, code, message)
  }
}

// 服务器要求等待期间，同一工作区的读、写和组件重建都不能绕过等待。
export const orgWaiting = shallowRef(false)
let resumeAt = 0
let waitTimer:number | undefined
function endWait() {
  clearTimeout(waitTimer)
  resumeAt = 0
  orgWaiting.value = false
}
watch(user, endWait, {flush:'sync'})
function defer(status:number, code:string, seconds:number, requestId?:string) {
  resumeAt = Math.max(resumeAt, performance.now() + seconds * 1000)
  clearTimeout(waitTimer)
  const remaining = Math.ceil((resumeAt - performance.now()) / 1000)
  orgWaiting.value = remaining > 0
  waitTimer = window.setTimeout(endWait, remaining * 1000)
  return new OrgFailure(status,code,'服务暂不可用，请在 ' + remaining + ' 秒后再试。',requestId,remaining)
}

export async function orgRequest<T>(path:string, signal:AbortSignal, method='GET', body?:unknown,
                                    versions:Record<string,string> = {}) {
  const actor = user.value
  if (!orgAvailable.value || !actor?.tenant_id || !actor.context_version || !csrf) throw new Error()
  if (resumeAt > performance.now()) throw defer(429,'RATE_LIMITED',0)
  const headers = new Headers({ Accept:'application/json', 'X-Context-Version':actor.context_version, ...versions })
  if (method !== 'GET') {
    headers.set('X-CSRF-Token', csrf)
    headers.set('Content-Type', 'application/json')
  }
  const response = await fetch('/api/v2/tenants/' + encodeURIComponent(actor.tenant_id) + '/' + path, {
    method, headers, signal, body:JSON.stringify(body), cache:'no-store', credentials:'same-origin',
    mode:'same-origin', redirect:'error', referrerPolicy:'no-referrer',
  })
  const data = await response.json().catch(() => null)
  signal.throwIfAborted()
  if (user.value !== actor) throw new Error()
  if (!response.ok) {
    if (response.status === 401 || data?.code === 'ROLE_CONTEXT_CHANGED') {
      invalidate('invalidate')
      sessionNotice.value = data?.code==='REAUTH_REQUIRED' ? '您的门店或角色权限已变更，请重新登录。' : '登录或工作区已变化，请重新加载。'
    }
    const wait = Number(response.headers.get('Retry-After') ?? data?.retry_after)
    if ((response.status === 429 || response.status === 503) && Number.isInteger(wait) && wait > 0) {
      throw defer(response.status,data?.code,wait,data?.request_id)
    }
    throw new OrgFailure(response.status,data?.code,data?.message || '请求失败，请重新加载。',data?.request_id)
  }
  const policy = Number(response.headers.get('X-Policy-Revision'))
  if (!data || !Number.isSafeInteger(policy) || policy < 1) throw new Error()
  return { data:data as T, policy }
}
