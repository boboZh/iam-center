import { shallowRef } from 'vue'

export const roles = {
  PLATFORM_SUPER_ADMIN: '平台超级管理员', PLATFORM_ADMIN: '平台管理员',
  PLATFORM_AUDITOR: '平台审计员', TENANT_ADMIN: '租户管理员',
}
export type Entry = 'platform' | 'tenant'
export interface Session {
  entry: Entry
  role: keyof typeof roles
  display_name: string
  tenant_id: string | null
  tenant_name: string | null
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

export interface SubscribedProduct extends Omit<Product, 'status'> {
  starts_at: number
  expires_at: number | null
  admin_count: number
}

export interface ProductAdmin {
  membership_id: string
  account_id: string
  display_name: string
  account_status: Status
  membership_status: Status
  admin_version: number
}

export interface AdminRoster {
  product_id: string
  roster_version: number
  items: ProductAdmin[]
}
