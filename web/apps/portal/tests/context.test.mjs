import test from 'node:test'
import assert from 'node:assert/strict'
import { effectScope } from 'vue'
import { checkResponse, parseContext, PortalError, readCsrf, useRetryAfter } from '../src/context.ts'

test('仅对 429 RATE_LIMITED 接受 Retry-After 中的正安全整数秒', async () => {
  for (const [status, code, header, seconds] of [
    [429, 'RATE_LIMITED', '17', 17],
    [429, 'RATE_LIMITED', '9007199254740991', Number.MAX_SAFE_INTEGER],
    [429, 'INVALID_REQUEST', '17', undefined],
    [503, 'RATE_LIMITED', '17', undefined],
    ...[undefined, '', '0', '-1', '1.5', '1e2', '2, 3', '9007199254740992', '9'.repeat(500)]
      .map(value => [429, 'RATE_LIMITED', value, undefined]),
  ]) {
    const headers = header === undefined ? {} : { 'Retry-After': header }
    const response = Response.json({ code }, { status, headers })
    await assert.rejects(checkResponse(response, 200), error => {
      assert.ok(error instanceof PortalError)
      assert.equal(error.code, code)
      assert.equal(error.retryAfter, seconds)
      return true
    })
  }
})

test('登录和改密共用的退避到期后解除，离开页面后不再计时或接受迟到的响应', t => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'] })
  const scope = effectScope()
  const { remaining, backOff } = scope.run(useRetryAfter)
  assert.equal(backOff(new PortalError('RATE_LIMITED')), false)
  assert.equal(remaining.value, 0)
  const limited = new PortalError('RATE_LIMITED', 2)
  assert.equal(backOff(limited), true)
  assert.equal(remaining.value, 2)
  t.mock.timers.tick(1000)
  assert.equal(remaining.value, 1)
  t.mock.timers.tick(1000)
  assert.equal(remaining.value, 0)
  backOff(new PortalError('RATE_LIMITED', Number.MAX_SAFE_INTEGER))
  t.mock.timers.tick(1000)
  assert.equal(remaining.value, Number.MAX_SAFE_INTEGER - 1)
  scope.stop()
  assert.equal(backOff(limited), false)
  t.mock.timers.tick(1000)
  assert.equal(remaining.value, Number.MAX_SAFE_INTEGER - 1)
})

test('上下文按页面和可信入口隔离', () => {
  const login = { next: 'LOGIN', entry: 'BUSINESS' }
  assert.deepEqual(parseContext('flow', login, 'token'), { ...login, csrf: 'token' })
  assert.throws(() => parseContext('logout', login, 'token'))
  for (const next of ['CONFIRM_TENANT', 'CHANGE_PASSWORD']) {
    assert.throws(() => parseContext('flow', { ...login, next }, 'token'))
  }
  assert.throws(() => readCsrf(new Headers()))
  assert.throws(() => readCsrf(new Headers({ 'X-CSRF-Token': 'bad' })))
})

test('仅接受本站授权地址，改密和继续授权共用校验', () => {
  for (const authorize of ['//other.test', 'https://other.test', '/oauth2/authorize?state=x#y', '/login', undefined]) {
    assert.throws(() => parseContext('flow', { next: 'CONTINUE', entry: 'TENANT', authorize }, 'token'))
    assert.throws(() => parseContext('password', { next: 'CHANGE_PASSWORD', account_type: 'PERSONAL', authorize }, 'token'))
  }
  const authorize = '/oauth2/authorize?state=one%2Btwo'
  assert.equal(parseContext('flow', { next: 'CONTINUE', entry: 'TENANT', authorize }, 'token').authorize, authorize)
})

test('自助改密仅个人账号要求布尔密码状态', () => {
  const personal = { next: 'SELF_PASSWORD', account_type: 'PERSONAL' }
  for (const password_set of [undefined, null, 0, 'false']) {
    assert.throws(() => parseContext('password', { ...personal, password_set }, 'token'))
  }
  for (const password_set of [true, false]) {
    assert.equal(parseContext('password', { ...personal, password_set }, 'token').password_set, password_set)
  }
  const admin = { ...personal, account_type: 'TENANT_ADMIN' }
  assert.deepEqual(parseContext('password', admin, 'token'), { ...admin, csrf: 'token' })
})
