import { onScopeDispose, ref } from 'vue'

export type Entry = 'BUSINESS' | 'PLATFORM' | 'TENANT'
export type AccountType = 'PERSONAL' | 'PLATFORM' | 'TENANT_ADMIN'
export type InvitationContext = { csrf: string; next: 'ANONYMOUS' | 'SIGNED_IN' }
type Page = 'invitation' | 'flow' | 'password' | 'logout'

export type Flow = { csrf: string; entry: Entry } & (
  | { next: 'LOGIN' | 'CHANGE_PASSWORD' | 'CONFIRM_TENANT' }
  | { next: 'CONTINUE'; authorize: string }
)
export type PasswordContext = { csrf: string; account_type: AccountType } & (
  | { next: 'CHANGE_PASSWORD'; authorize: string }
  | { next: 'SELF_PASSWORD'; account_type: 'PERSONAL'; password_set: boolean }
  | { next: 'SELF_PASSWORD'; account_type: 'PLATFORM' | 'TENANT_ADMIN' }
)
type LogoutContext = { csrf: string; next: 'LOGOUT' }

export class PortalError extends Error {
  code: string
  readonly retryAfter?: number
  constructor(code = 'INVALID_RESPONSE', retryAfter?: number) {
    super(code)
    this.code = code
    this.retryAfter = retryAfter
  }
}

export async function checkResponse(response: Response, status: number) {
  if (response.status === status) return
  const error = await response.json().catch(() => null)
  const code = typeof error?.code === 'string' ? error.code : 'INVALID_RESPONSE'
  if (response.status === 429 && code === 'RATE_LIMITED') {
    const header = response.headers.get('Retry-After')
    if (header && /^[0-9]+$/.test(header)) {
      const seconds = Number(header)
      if (Number.isSafeInteger(seconds) && seconds > 0) throw new PortalError(code, seconds)
    }
  }
  throw new PortalError(code)
}

export function useRetryAfter() {
  const remaining = ref(0)
  let timer: ReturnType<typeof setInterval> | undefined
  let disposed = false
  onScopeDispose(() => {
    disposed = true
    clearInterval(timer)
  })

  function backOff(error: unknown) {
    if (disposed || !(error instanceof PortalError) || !error.retryAfter) return false
    start(error.retryAfter)
    return true
  }

  function start(seconds: number) {
    if (disposed) return
    const startedAt = Date.now()
    remaining.value = seconds
    clearInterval(timer)
    // 按实际经过的秒数更新，避免后台标签页计时漂移和超长延时溢出。
    timer = setInterval(() => {
      const elapsed = Math.max(0, Math.floor((Date.now() - startedAt) / 1000))
      remaining.value = Math.max(0, seconds - elapsed)
      if (!remaining.value) clearInterval(timer)
    }, 1000)
  }
  return { remaining, backOff, start }
}

export function readCsrf(headers: Headers) {
  const token = headers.get('X-CSRF-Token')
  if (!token || !/^[a-f0-9]{64}$/.test(token)) throw new PortalError()
  return token
}

export function parseContext(page: Page, data: unknown, csrf: string): Flow | PasswordContext | LogoutContext | InvitationContext {
  if (!data || typeof data !== 'object') throw new PortalError()
  const { entry, next, account_type, authorize, password_set } = data as Record<string, unknown>
  // 续接地址只能是服务端重建的本站授权路径。绝不从页面 URL 取回跳地址。
  const resume = () => {
    if (typeof authorize !== 'string' || !/^\/oauth2\/authorize\?[^#\s]+$/.test(authorize)) throw new PortalError()
    return authorize
  }
  if (page === 'flow' && (entry === 'BUSINESS' || entry === 'TENANT' || entry === 'PLATFORM')) {
    if (next === 'CONTINUE') return { csrf, entry, next, authorize: resume() }
    if (next === 'LOGIN' || (next === 'CHANGE_PASSWORD' && entry !== 'BUSINESS')
        || (next === 'CONFIRM_TENANT' && entry === 'TENANT')) return { csrf, entry, next }
  }
  if (page === 'password' && (account_type === 'PERSONAL' || account_type === 'PLATFORM' || account_type === 'TENANT_ADMIN')) {
    if (next === 'SELF_PASSWORD') {
      if (account_type !== 'PERSONAL') return { csrf, next, account_type }
      if (typeof password_set !== 'boolean') throw new PortalError()
      return { csrf, next, account_type, password_set }
    }
    if (next === 'CHANGE_PASSWORD') return { csrf, next, account_type, authorize: resume() }
  }
  if (page === 'invitation' && (next === 'ANONYMOUS' || next === 'SIGNED_IN')) return { csrf, next }
  if (page === 'logout' && next === 'LOGOUT') return { csrf, next }
  throw new PortalError()
}

export function loadContext(page: 'flow'): Promise<Flow>
export function loadContext(page: 'password'): Promise<PasswordContext>
export function loadContext(page: 'invitation'): Promise<InvitationContext>
export function loadContext(page: 'logout'): Promise<LogoutContext>
export async function loadContext(page: Page) {
  const response = await fetch('/api/auth/portal-context', {
    mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    headers: { 'X-Portal-Page': page, Accept: 'application/json' },
  })
  await checkResponse(response, 200)
  return parseContext(page, await response.json(), readCsrf(response.headers))
}
