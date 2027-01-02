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
  const preview = { identity_status: 'ANONYMOUS', tenant_name: '测试企业', phone_masked: '138****0000', products: [], expires_at: 1900000000 }
  async function open(signed = false, products = [], identity = {}) {
    flow = { next: signed ? 'SIGNED_IN' : 'ANONYMOUS' }
    reply = { json: { ...preview, products, identity_status: signed ? 'MATCH' : 'ANONYMOUS', ...identity } }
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
  reply = { json: { next: 'JOINED', tenant_id: crypto.randomUUID(), products: [] } }
  await button('确认加入').click()
  await see('已加入测试企业')
  last('invitations/accept', { invitation_token, confirm: true, code })
  await open(true)
  reply = { status: 403, json: { code: 'ACCESS_DENIED' } }
  await button('确认加入').click()
  await see('账号或成员暂时不能加入')
  last('invitations/accept', { invitation_token, confirm: true })
  const switchButton = button('退出当前账号，以受邀手机号验证加入')
  assert.equal(await switchButton.count(), 0)
  await open(true, [], { identity_status: 'MEMBER_DISABLED' })
  await see('成员资格已停用')
  assert.equal(await button('确认加入').count(), 0)
  await open(true, [], { identity_status: 'NO_PHONE' })
  await see('未绑定手机号')
  await switchButton.waitFor()
  await open(true, [], { identity_status: 'MISMATCH', current_phone_masked: '139****1234' })
  await see('当前浏览器已登录账号 139****1234，与受邀手机号 138****0000 不一致。')
  assert.equal(await button('确认加入').count(), 0)
  assert.equal(await button('获取验证码').count(), 0)
  flow = { next: 'ANONYMOUS' }
  await page.route('**/api/auth/logout', route => route.fulfill({ status: 204 }))
  reply = { json: preview }
  await switchButton.click()
  await button('获取验证码').waitFor()
  last('invitations/preview', { invitation_token })
  assert.equal(await switchButton.count(), 0)
  await page.goto(origin + '/login')
  reply = { status: 401, json: { code: 'INVALID_CREDENTIALS' } }
  await page.goto(invite)
  await see('邀请链接已失效')
  assert.equal(await button('确认加入').count(), 0)
  await page.goto(origin + '/login')
  await page.context().route('https://app.test/**', route => route.fulfill({ body: '进入产品' }))
  const products = ['FORM', 'POS', 'BAD', 'OFF'].map(product_code =>
    ({ product_code, product_name: '产品', available: product_code !== 'OFF' }))
  await open(true, products)
  await see('产品 · FORM')
  await see('入口暂不可用')
  assert.equal(await page.getByRole('link').count(), 0)
  const entries = products.map(({ product_code, product_name }) => ({
    product_code, product_name, next: 'OPEN_PRODUCT',
    invitation_context: product_code[0].repeat(43), entry_url: 'https://app.test/' + product_code,
  }))
  entries[2].entry_url += '?other'
  entries[3] = { product_code: 'OFF', product_name: '产品', next: 'UNAVAILABLE', reason: 'PRODUCT_NOT_SUBSCRIBED' }
  reply = { json: { next: 'JOINED', tenant_id: crypto.randomUUID(), products: entries } }
  await button('确认加入').click()
  await see('已加入测试企业')
  await see('产品或订阅暂不可用')
  await see('入口暂不可用，请联系管理员')
  await fits()
  assert.equal(await page.getByRole('link').count(), 2)
  for (const item of [entries[1], entries[0]]) {
    const opened = page.context().waitForEvent('page', { timeout: 4000 })
    await page.getByRole('link', { name: new RegExp(item.product_code) }).click()
    const tab = await opened
    await tab.waitForURL(item.entry_url + '#invitation_context=' + item.invitation_context, { timeout: 3500 })
    await tab.close()
    assert.equal(page.url(), origin + '/invite')
  }
  assert.equal(await page.getByRole('link').count(), 0)
  await see('企业成员关系已保留')
  console.log('PASS 预览、匿名加入、切换身份、失效、产品不可用及定向跳转')

  const initial = writes.length
  const tenant_id = crypto.randomUUID()
  await page.route(origin+'/api/v2/workspace', route=>route.fulfill({
    json:{entry:'DELEGATE',tenant_id,tenant_name:'青禾商贸',role_id:crypto.randomUUID(),
      role_name:'门店受托人',available_actions:['member.read'],context_version:'2'},
    headers:{'X-CSRF-Token':csrf}
  }))
  await page.route(origin+'/api/v2/tenants/'+tenant_id+'/members**', route=>route.fulfill({
    status:401,json:{code:'REAUTH_REQUIRED'}
  }))
  await page.goto(origin+'/workspace')
  await see('您的门店或角色权限已变更，请重新登录。')
  assert.equal(await page.getByText('个人任职').count(),0)
  assert.equal(writes.length,initial)
  reply={status:200,json:{next:'LOGIN'},headers:{'X-CSRF-Token':csrf}}
  await button('重新登录').click()
  await see('验证本人身份')
  assert.deepEqual(writes.slice(initial).map(([name,body])=>[name,body]),[
    ['/api/auth/workspace/start',{reauthenticate:true}]
  ])
  await fits()
  console.log('PASS 受托工作区改权清理、禁止静默续接、主动重登')
  assert.deepEqual(errors, [])
}

;(async () => {
  const browser = await chromium.launch({ channel: 'chrome' })
  try { await exercise(browser) } finally { await browser.close() }
})().catch(error => { console.error(error); process.exitCode = 1 })
