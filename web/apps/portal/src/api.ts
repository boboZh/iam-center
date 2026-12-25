import type { Router } from 'vue-router'
import { checkResponse, loadContext, PortalError, readCsrf } from './context'

type PortalAction = 'invitations/preview' | 'invitations/accept'
  | 'login' | 'sms/send' | 'login/sms' | 'password/set' | 'password/reset-by-sms' | 'change-password' | 'confirm-tenant' | 'logout'

export async function post(path: PortalAction, csrf: string, body?: Record<string, string | boolean>) {
  const invitation = path.startsWith('invitations/')
  const response = await fetch((invitation ? '/api/' : '/api/auth/') + path, {
    method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
    cache: 'no-store', referrerPolicy: 'strict-origin',
    headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body),
  })
  await checkResponse(response, invitation || path === 'login' || path === 'login/sms' ? 200 : 204)
  return response
}

// 复核写入后轮换的 Cookie，避免另一标签页已更换会话时继续错误的授权。
export async function proceed(router: Router, response: Response, next: unknown) {
  const token = readCsrf(response.headers)
  const context = await loadContext('flow')
  if (token !== context.csrf || next !== context.next) throw new PortalError('SESSION_REVOKED')
  switch (context.next) {
    case 'CHANGE_PASSWORD': return router.replace('/change-password')
    case 'CONFIRM_TENANT': return router.replace('/select-tenant')
    case 'CONTINUE':
      await router.replace('/oauth/callback')
      window.location.replace(context.authorize)
      return
    default: throw new PortalError()
  }
}

export function rateLimitMessage(seconds?: number) {
  return seconds ? `操作过于频繁，请在 ${seconds} 秒后重试。` : '操作过于频繁，请稍后重试。'
}

export function message(error: unknown) {
  const failure = error instanceof PortalError ? error : undefined
  switch (failure?.code) {
    case 'INVALID_CREDENTIALS':
    case 'SESSION_REVOKED': return '登录请求已失效，请返回原应用重新发起登录。'
    case 'RATE_LIMITED': return rateLimitMessage(failure.retryAfter)
    case 'ACCESS_DENIED': return '当前请求未获授权，请从原应用重新进入。'
    case 'FORBIDDEN_ADMIN_SCOPE': return '当前账号无法执行此操作，请联系管理员。'
    case 'NO_AVAILABLE_TENANT': return '没有可用租户，请联系管理员。'
    case 'INVALID_REQUEST': return '请检查输入内容后重试。'
    default: return '服务暂时不可用，请稍后重试。'
  }
}
