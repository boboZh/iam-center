// 构建后执行。请求全部由 Playwright 拦截，不使用本地服务。
const assert = require('node:assert/strict')
const { chromium } = require('playwright')
const path = require('node:path')
const csrf = 'a'.repeat(64)
const phone = '13800000000'
const code = '012345'
const password = 'Test1234!'
const origin = 'https://auth.iam.test'

async function exercise(browser) {
  const page = await browser.newPage({ viewport: { width: 320, height: 800 } })
  page.setDefaultTimeout(3500)
  let flow = { entry: 'BUSINESS', next: 'LOGIN' }
  let token = csrf
  const writes = []
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  let reply = { status: 503, json: { code: 'AUTH_STATE_UNAVAILABLE' } }
  await page.route('**/*', route => {
    const req = route.request()
    const url = new URL(req.url())
    const name = url.pathname
    if (url.origin === 'https://app.test') return route.fulfill({ body: '进入产品' })
    if (url.origin !== origin) return route.abort()
    if (name === '/api/auth/portal-context') {
      return route.fulfill({ json: flow, headers: { 'X-CSRF-Token': token } })
    }
    if (req.method() === 'POST') {
      writes.push([name, req.postDataJSON(), req.headers()['x-csrf-token']])
      return route.fulfill(reply)
    }
    if (name === '/oauth2/authorize') return route.fulfill({ body: '授权续接' })
    return route.fulfill({ path: path.join(__dirname, '../dist', name.startsWith('/assets/') ? name : 'index.html') })
  })
  const button = name => page.getByRole('button', { name, exact: true })
  const fill = (name, value) => page.getByLabel(name, { exact: true }).fill(value)
  const see = text => page.getByText(text).first().waitFor()
  const fits = async () => assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  const last = (path, body) => assert.deepEqual(writes.at(-1), ['/api/' + path, body, csrf])
  await page.goto(origin + '/login')
  await fill('手机号', phone)
  await fits()
  await button('获取验证码').click()
  await see('短信服务暂不可用')
  last('auth/sms/send', { purpose: 'LOGIN', phone })
  await button('密码登录').click()
  await fill('密码', password)
  reply = { status: 401, json: { code: 'INVALID_CREDENTIALS' } }
  await button('登录').click()
  await see('账号或密码不正确')
  last('auth/login', { identifier: phone, password })
  await button('验证码登录').click()
  reply = { status: 204 }
  await button('获取验证码').click()
  await see('秒后重发')
  await fits()
  await fill('短信验证码', code)
  reply = { status: 401, json: { code: 'INVALID_CREDENTIALS' } }
  await button('登录').click()
  await see('验证码错误')
  last('auth/login/sms', { phone, code })
  await fill('短信验证码', code)
  token = 'b'.repeat(64)
  flow = { ...flow, next: 'CONTINUE', authorize: '/oauth2/authorize?state=business' }
  reply = { json: { next: 'CONTINUE' }, headers: { 'X-CSRF-Token': token } }
  await button('登录').click()
  await page.waitForURL(origin + flow.authorize)
  token = csrf
  for (const entry of ['TENANT', 'PLATFORM']) {
    flow = { next: 'LOGIN', entry }
    await page.goto(origin + '/login')
    await fill('用户名', 'admin')
    assert.equal(await page.locator('input').count(), 2)
    assert.equal(await button('获取验证码').count(), 0)
  }
  flow = { entry: 'BUSINESS', next: 'LOGIN' }
  await page.goto(origin + '/login')
  await fill('手机号', phone)
  reply = { status: 429, json: { code: 'RATE_LIMITED' }, headers: { 'Retry-After': '31' } }
  await button('获取验证码').click()
  await see('31 秒后重发')
  assert.ok(await button('登录').isEnabled())
  await fill('短信验证码', code)
  reply = { status: 403, json: { code: 'ACCESS_DENIED' } }
  await button('登录').click()
  await see('联系管理员获取邀请')
  await fill('短信验证码', code)
  reply = { status: 403, json: { code: 'NO_AVAILABLE_TENANT' } }
  await button('登录').click()
  await see('没有可用租户')
  console.log('PASS 业务双方式登录、短信故障、倒计时、续接和管理入口')
  assert.equal(await button('忘记密码？').count(), 0)
  flow = { entry: 'BUSINESS', next: 'LOGIN' }
  await page.goto(origin + '/login')
  await button('密码登录').click()
  await button('忘记密码？').click()
  await fill('手机号', phone)
  reply = { status: 204 }
  await button('获取验证码').click()
  await see('秒后重发')
  last('auth/sms/send', { purpose: 'RESET_PASSWORD', phone })
  await fill('短信验证码', code)
  await fill('新密码', password)
  await fill('确认新密码', 'wrong')
  await button('确认重置').click()
  await see('两次输入的新密码不一致')
  await fill('确认新密码', password)
  await button('确认重置').click()
  await see('密码已重置')
  last('auth/password/reset-by-sms', { phone, code, new_password: password })
  await fits()
  console.log('PASS 业务短信找回、密码确认、重登提示')
  for (const password_set of [false, true]) {
    flow = { next: 'SELF_PASSWORD', account_type: 'PERSONAL', password_set }
    await page.goto(origin + '/change-password')
    if (password_set) {
      await see('已设置密码')
      await fill('当前密码', 'OldPass1')
    } else {
      await see('未设置密码')
      assert.equal(await page.getByLabel('手机号', { exact: true }).count(), 0)
      await button('获取验证码').click()
      await see('秒后重发')
      last('auth/sms/send', { purpose: 'SET_PASSWORD' })
      await fill('短信验证码', code)
    }
    await fill('新密码', password)
    await fill('确认新密码', password)
    await button(password_set ? '确认修改' : '确认设置').click()
    await see(password_set ? '密码已修改' : '密码已设置')
    if (password_set) last('auth/change-password', { old_password: 'OldPass1', new_password: password })
    else last('auth/password/set', { code, new_password: password })
  }
  console.log('PASS 本人密码状态、首次设密与旧密码修改')
  const invitation_token = 'i'.repeat(43)
  const invite = origin + '/invite#invitation_token=' + invitation_token
  const preview = { tenant_name: '测试企业', phone_masked: '138****0000', product_name: null, expires_at: 1900000000 }
  async function open(signed = false, product_name = null) {
    flow = { next: signed ? 'SIGNED_IN' : 'ANONYMOUS' }
    reply = { json: { ...preview, product_name } }
    const count = writes.length
    await page.goto(invite)
    await see('加入测试企业')
    assert.equal(page.url(), origin + '/invite')
    assert.equal(writes.length, count + 1)
    last('invitations/preview', { invitation_token })
    await fits()
  }
  await open()
  reply = { status: 503, json: { code: 'AUTH_STATE_UNAVAILABLE' } }
  await button('获取验证码').click()
  await see('服务暂时不可用')
  assert.equal(await button('密码登录').count(), 0)
  reply = { status: 204 }
  await button('获取验证码').click()
  await see('秒后重发')
  last('auth/sms/send', { purpose: 'ACCEPT_INVITATION', invitation_token })
  await fill('短信验证码', code)
  reply = { json: { next: 'JOINED', tenant_id: crypto.randomUUID() } }
  await button('确认加入').click()
  await see('已加入测试企业')
  last('invitations/accept', { invitation_token, confirm: true, code })
  await open(true)
  reply = { status: 403, json: { code: 'ACCESS_DENIED' } }
  await button('确认加入').click()
  await see('不匹配')
  last('invitations/accept', { invitation_token, confirm: true })
  flow = { next: 'ANONYMOUS' }
  await page.route('**/api/auth/logout', route => route.fulfill({ status: 204 }))
  reply = { json: preview }
  await button('退出统一登录并切换身份').click()
  await button('获取验证码').waitFor()
  await page.goto(origin + '/login')
  reply = { status: 401, json: { code: 'INVALID_CREDENTIALS' } }
  await page.goto(invite)
  await see('邀请链接已失效')
  assert.equal(await button('确认加入').count(), 0)
  const invitation_context = 'c'.repeat(43)
  for (const reason of ['PRODUCT_NOT_SUBSCRIBED', 'ACCESS_DENIED', 'bad-url', 'ok']) {
    await page.goto(origin + '/login')
    await open(true, '产品')
    const result = { tenant_id: crypto.randomUUID(), target_product_id: crypto.randomUUID() }
    if (reason === 'ok' || reason === 'bad-url') {
      Object.assign(result, { next: 'OPEN_PRODUCT', invitation_context,
        entry_url: reason === 'ok' ? 'https://app.test/start' : 'https://app.test/start?other' })
    } else Object.assign(result, { next: 'UNAVAILABLE', reason })
    reply = { json: result }
    await button('确认加入').click()
    if (reason === 'ok') await page.waitForURL('https://app.test/start#invitation_context=' + invitation_context)
    else {
      await see('成员关系已保留')
      assert.equal(page.url(), origin + '/invite')
    }
  }
  console.log('PASS 预览、匿名加入、切换身份、失效、产品不可用及定向跳转')
  assert.deepEqual(errors, [])
}

;(async () => {
  const browser = await chromium.launch({ channel: 'chrome' })
  try { await exercise(browser) } finally { await browser.close() }
})().catch(error => { console.error(error); process.exitCode = 1 })
