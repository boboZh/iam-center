// 只连接本次 Testcontainers 启动的 Spring Boot。网关使用仓库配置和已构建的 Portal。
const { chromium } = require('playwright')
const { execFileSync, spawn } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const assert = require('node:assert/strict')
const { setTimeout: wait } = require('node:timers/promises')
const pipe = process.argv[2] === 'invitation'
  ? require('node:readline').createInterface({ input: process.stdin })[Symbol.asyncIterator]() : null
let input, scenario, params, httpsPort, serverPort, password, replacement, origin
// Node 被强制终止时，JUnit 仍会清理本次测试的证书和网关配置。
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'iam-portal-'))

function gateway() {
  fs.mkdirSync(path.join(tmp, 'logs'))
  // 管理页面用例加载管理站点构建产物。单独验证 BFF 时用空白文档提供同源上下文。
  fs.mkdirSync(path.join(tmp, 'admin'))
  fs.writeFileSync(path.join(tmp, 'admin/index.html'), '<!doctype html><title>IAM</title>')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=auth.iam.test', '-keyout', 'privkey.pem', '-out', 'fullchain.pem'], { cwd: tmp, stdio: 'ignore' })
  const source = path.resolve(__dirname, '../../../../deploy/nginx')
  for (const name of ['iam.conf', 'https.inc', 'static.inc']) {
    const config = fs.readFileSync(path.join(source, name), 'utf8')
      .replaceAll('8443', String(httpsPort)).replace('host.docker.internal:8080', '127.0.0.1:' + serverPort)
      .replaceAll('/etc/nginx/conf.d', tmp).replaceAll('/etc/nginx/tls', tmp)
      .replaceAll('/srv/portal', path.resolve(__dirname, '../dist'))
      .replaceAll('/srv/admin', scenario.startsWith('admin-') ? path.resolve(__dirname, '../../admin/dist') : path.join(tmp, 'admin'))
      .replaceAll('listen 443', 'listen 127.0.0.1:' + httpsPort)
      .replace('/dev/stdout', 'access.log')
    fs.writeFileSync(path.join(tmp, name), config)
  }
  fs.writeFileSync(path.join(tmp, 'test.conf'), `daemon off; pid nginx.pid; events {} http {
    types { text/html html; text/css css; application/javascript js; image/png png; image/svg+xml svg; }
    access_log off; include iam.conf;
    ${pipe ? `server {
      listen 127.0.0.1:${httpsPort} ssl;
      server_name app.test;
      ssl_certificate fullchain.pem;
      ssl_certificate_key privkey.pem;
      default_type text/html;
      location = /callback { return 200 '<title>产品回调</title>'; }
      location = /start { return 200 '<title>产品入口</title>'; }
      location / { return 404; }
    }` : ''}
  }`)
  return spawn('nginx', ['-p', tmp + '/', '-c', 'test.conf', '-e', 'stderr'], { stdio: 'inherit' })
}

async function checkCallback(page, action) {
  const [result] = await Promise.all([
    page.waitForResponse(r => r.url().startsWith(origin + '/oauth2/authorize?') && r.status() === 302),
    action(),
  ])
  const target = new URL(result.headers().location)
  assert.ok(target.origin + target.pathname === params.redirect_uri)
  assert.ok(target.searchParams.has('code') && target.searchParams.get('state') === params.state)
}

async function checkLayout(page, name) {
  for (const width of [1280, 1024, 720, 390, 360, 320]) {
    await page.setViewportSize({ width, height: 800 })
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
    if (process.env.PORTAL_SCREENSHOTS && [1280, 390].includes(width)) {
      await page.screenshot({ path: path.join(process.env.PORTAL_SCREENSHOTS, name + '-' + width + '.png') })
    }
  }
}

async function exerciseBff(page, context) {
  const admin = new URL(params.redirect_uri).origin
  const entry = scenario === 'bff-platform' ? 'platform' : 'tenant'
  const cookie = async (site, name) => (await context.cookies(site)).find(c => c.name === name)
  const requests = []
  page.on('request', request => requests.push(request))
  await page.goto(admin + '/')
  const call = (route, csrf, body) => page.evaluate(async ({ route, csrf, body }) => {
    const headers = { Accept: 'application/json' }
    if (csrf) headers['X-CSRF-Token'] = csrf
    if (body) headers['Content-Type'] = 'application/json'
    const result = await fetch('/bff/admin/' + route, {
      method: csrf ? 'POST' : 'GET', headers, body: body && JSON.stringify(body), redirect: 'error',
    })
    return { status: result.status, csrf: result.headers.get('X-CSRF-Token'),
      body: result.status === 204 ? null : await result.json() }
  }, { route, csrf, body })
  const pre = await call('session')
  assert.equal(pre.status, 200)
  assert.equal(pre.body.authenticated, false)
  const before = await cookie(admin, '__Host-iam-admin')
  assert.ok(before && pre.csrf)
  const login = await call('login', pre.csrf, { entry })
  if (login.status !== 200) console.error('BFF login', login.status, login.body.code)
  assert.equal(login.status, 200)
  assert.ok(login.body.authorize.startsWith(origin + '/oauth2/authorize?'))
  await page.goto(login.body.authorize)
  await page.getByLabel('用户名').fill(input.identifier)
  await page.getByLabel('密码', { exact: true }).fill(password)
  await page.getByRole('button', { name: '登录', exact: true }).click()
  await page.waitForURL(admin + '/' + entry)
  const current = await cookie(admin, '__Host-iam-admin')
  assert.ok(current && current.value !== before.value && current.secure && current.httpOnly && current.sameSite === 'Lax')
  assert.ok(await cookie(origin, '__Host-iam'))
  assert.ok(!await cookie(origin, '__Host-iam-admin') && !await cookie(admin, '__Host-iam'))
  const session = await call('session')
  assert.ok(session.csrf && session.csrf !== pre.csrf && session.body.authenticated)
  assert.equal(session.body.entry, entry)
  const api = entry === 'platform' ? 'tenants' : 'tenants/' + session.body.tenant_id + '/members'
  const list = await call('api/admin/' + api)
  assert.equal(list.status, 200)
  assert.ok(!/access_token|refresh_token|id_token|code_verifier|client_secret/.test(JSON.stringify([login, session, list])))
  assert.equal((await call('logout', pre.csrf)).status, 403)
  const logout = await call(entry === 'platform' ? 'logout' : 'logout-all', session.csrf)
  assert.ok(!await cookie(admin, '__Host-iam-admin'))
  if (entry === 'platform') {
    assert.equal(logout.status, 200)
    assert.deepEqual(logout.body, { redirect: origin + '/logout' })
    await page.goto(logout.body.redirect)
    await page.getByRole('button', { name: '确认退出' }).click()
    await page.getByText('已退出统一登录').waitFor()
    assert.equal(page.url(), origin + '/logout')
    assert.ok(!await cookie(origin, '__Host-iam'))
    const writes = requests.filter(r => r.url() === origin + '/api/auth/logout' && r.method() === 'POST')
    assert.equal(writes.length, 1)
    const headers = await writes[0].allHeaders()
    assert.ok(headers.origin === origin && headers['x-csrf-token'])
  } else {
    assert.equal(logout.status, 204)
    await page.goto(origin + '/logout')
    await page.getByText('当前未登录').waitFor()
  }
  for (const request of requests) {
    assert.ok(!request.url().includes('/oauth2/token') && !(await request.allHeaders()).authorization)
  }
}

async function exercise(browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } })
  let page = await context.newPage()
  const errors = []
  context.on('weberror', e => errors.push(e.error().name))
  context.setDefaultTimeout(6500)
  if (scenario === 'delegate-workspace') {
    await page.goto(origin + '/workspace')
    await page.getByLabel('手机号').fill(input.identifier)
    await page.getByLabel('密码', {exact:true}).fill(input.password)
    const button = name => page.getByRole('button', { name })
    await button('登录').first().click()
    await button(/TENANT1/).waitFor()
    assert.equal(await button(/SELF0/).count(),0)
    await button(/TENANT1/).click()
    await page.locator('.org-tree .org-item').filter({hasText:'总部'}).waitFor()
    await checkLayout(page,'delegate')
    await page.setViewportSize({width:1280,height:800})
    await button('成员与授权').click()
    const response = page.waitForResponse(r=>r.url().includes('/members?') && r.url().includes('role_id='))
    await page.getByLabel('按角色筛选').selectOption({label:'TENANT1'})
    assert.equal((await response).status(),200)
    assert.equal(await page.getByText(/全企持有人|角色与委派/).count(),0)
    await page.reload()
    await button('切换工作区').waitFor()
    assert.deepEqual(errors, [])
    return
  }
  if (scenario.startsWith('admin-')) {
    if (pipe) input.readSms = async () => (await pipe.next()).value
    await require('../../admin/tests/browser.cjs')(page, input, origin, checkLayout)
    assert.deepEqual(errors, [])
    return
  }
  if (scenario.startsWith('bff-')) {
    await exerciseBff(page, context)
    assert.deepEqual(errors, [])
    return
  }
  const start = origin + '/oauth2/authorize?' + new URLSearchParams(params)
  if (scenario === 'missing') {
    await page.goto(origin + '/login?entry=PLATFORM')
    await page.getByText('无法继续登录').waitFor()
    assert.equal(await page.locator('input').count(), 0)
    await page.goto(origin + '/select-tenant')
    await page.getByRole('alert').waitFor()
    assert.equal(await page.getByRole('radio').count(), 0)
    assert.equal((await context.cookies()).length, 0)
    return
  }
  await page.goto(start)
  const identifier = page.getByLabel(params.scope === 'openid' ? '手机号' : '用户名')
  await identifier.waitFor()
  if (scenario === 'login') await checkLayout(page, 'login')
  if (params.scope === 'openid') await page.getByRole('button', { name: '密码登录' }).click()
  const cookie = async () => (await context.cookies(origin)).find(c => c.name === '__Host-iam')
  const before = await cookie()
  assert.ok(before.secure && before.httpOnly && before.sameSite === 'Lax' && before.path === '/')
  const submit = async secret => {
    await identifier.fill(input.identifier)
    await page.getByLabel('密码', { exact: true }).fill(secret)
    await page.getByRole('button', { name: '登录', exact: true }).click()
  }
  if (scenario === 'forced' || scenario === 'self') {
    if (scenario === 'forced') {
      await submit(password)
      await page.getByText('请先修改密码').waitFor()
    } else {
      await checkCallback(page, () => submit(password))
      page = await context.newPage()
      await page.goto(origin + '/change-password')
    }
    const change = async (old, secret) => {
      await page.getByLabel('当前密码').fill(old)
      await page.getByLabel('新密码', { exact: true }).fill(secret)
      await page.getByLabel('确认新密码').fill(secret)
      await page.getByRole('button', { name: '确认修改' }).click()
    }
    if (scenario === 'forced') {
      await checkLayout(page, 'password')
      await change(password, 'Ab123456')
      await page.getByText('新密码长度须为 12～32 位。').waitFor()
    }
    await change('wrong', replacement)
    await page.getByText('当前密码不正确', { exact: false }).waitFor()
    await change(password, replacement)
    await page.getByText('密码已修改').waitFor()
    assert.ok(!await cookie())
    if (scenario === 'forced') {
      await page.getByRole('button', { name: '重新登录' }).click()
      await checkCallback(page, () => submit(replacement))
    } else {
      await page.reload()
      await page.getByText('无法修改密码').waitFor()
    }
  } else if (scenario === 'logout') {
    await checkCallback(page, () => submit(password))
    page = await context.newPage()
    const writes = []
    const authorizations = []
    page.on('request', request => {
      if (request.method() === 'POST') writes.push(request)
      if (request.url().includes('/oauth2/authorize')) authorizations.push(request)
    })
    await page.goto(origin + '/logout')
    const button = page.getByRole('button', { name: '确认退出' })
    await button.waitFor()
    await checkLayout(page, 'logout')
    assert.equal(writes.length, 0)
    assert.ok(await cookie())
    await button.click()
    await page.getByText('已退出统一登录').waitFor()
    assert.equal(writes.length, 1)
    const headers = await writes[0].allHeaders()
    assert.equal(writes[0].url(), origin + '/api/auth/logout')
    assert.ok(!headers.authorization && headers.origin === origin && headers['x-csrf-token'])
    assert.ok(!await cookie())
    assert.equal(page.url(), origin + '/logout')
    await page.reload()
    await page.getByText('当前未登录').waitFor()
    assert.equal(writes.length, 1)
    assert.equal(authorizations.length, 0)
    await page.goto(start)
    await page.getByLabel('手机号').waitFor()
  } else if (scenario === 'single-tenant') {
    await checkCallback(page, () => submit(password))
    const original = await cookie()
    page = await context.newPage()
    params.state = crypto.randomUUID()
    params.nonce = crypto.randomUUID()
    await checkCallback(page, () => page.goto(origin + '/oauth2/authorize?' + new URLSearchParams(params)))
    assert.ok((await cookie()).value === original.value)
  } else if (scenario === 'denied') {
    await submit(password)
    await page.getByRole('heading', { name: '没有可用租户' }).waitFor()
    await checkLayout(page, 'denied')
    assert.ok((await cookie()).value === before.value)
  } else {
    if (scenario === 'login') {
      await submit('wrong')
      await page.getByText('账号或密码不正确', { exact: false }).waitFor()
    }
    await checkCallback(page, () => submit(password))
    assert.ok((await cookie()).value !== before.value)
    if (scenario === 'platform') {
      const tenant = new URLSearchParams({ ...params, scope: 'openid tenant' })
      const target = origin + '/oauth2/authorize?' + tenant
      const tab = await context.newPage()
      await tab.goto(target)
      await tab.getByText('租户管理', { exact: true }).waitFor()
      await tab.getByLabel('用户名', { exact: true }).waitFor()
      assert.equal(tab.url(), origin + '/login')
      assert.equal(await tab.getByLabel('手机号').count(), 0)
    }
  }
  assert.deepEqual(errors, [])
}

async function main() {
  let nginx, browser
  try {
    nginx = gateway()
    for (let n = 0; n < 50 && !fs.existsSync(path.join(tmp, 'nginx.pid')); n++) await wait(40)
    assert.ok(nginx.exitCode == null && fs.existsSync(path.join(tmp, 'nginx.pid')))
    browser = await chromium.launch({
      channel: 'chrome', headless: true,
      // 保持测试库已登记的完整回调地址，仅在 Chrome 内将连接转给临时 Nginx。
      args: ['--no-proxy-server', '--host-resolver-rules=MAP auth.iam.test 127.0.0.1, MAP admin.iam.test:8443 127.0.0.1:' + httpsPort +
        (pipe ? ', MAP app.test:443 127.0.0.1:' + httpsPort : '') + ', MAP * ~NOTFOUND'],
    })
    await exercise(browser)
  } finally {
    try {
      if (browser) await browser.close()
    } finally {
      if (nginx && nginx.exitCode == null && nginx.signalCode == null) {
        nginx.kill('SIGTERM')
        await new Promise(resolve => nginx.once('exit', resolve))
      }
      fs.rmSync(tmp, { recursive: true, force: true })
    }
  }
}

async function start() {
  input = JSON.parse(pipe ? (await pipe.next()).value : fs.readFileSync(0, 'utf8'))
  ;({ scenario, params, httpsPort, serverPort, password, replacement } = input)
  origin = 'https://auth.iam.test:' + httpsPort
  try { await main() } finally { if (pipe) process.stdin.destroy() }
}
start().catch(error => {
  // 浏览器异常可能包含授权查询串和表单值。
  console.error(scenario, error.name, error.stack.split('\n').filter(line => /\.cjs:\d+/.test(line)).join('\n'))
  process.exitCode = 1
})
