// 用模拟同源 BFF 验证管理端构建，拦截剪贴板写入，避免覆盖本机内容。
const { chromium } = require('playwright')
const path = require('node:path')
const assert = require('node:assert/strict')

async function exercise(browser) {
  const page = await browser.newPage()
  page.setDefaultTimeout(3500)
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text } } })
  })
  const tenant_id = crypto.randomUUID()
  const product_id = crypto.randomUUID()
  const products = [
    { product_id: crypto.randomUUID(), product_name: '填报', product_code: 'FORM_A', status: 'ACTIVE' },
    { product_id, product_name: '填报', product_code: 'FORM_B', status: 'ACTIVE' },
  ]
  const root = '/bff/admin/api/admin/tenants/' + tenant_id
  const base = root + '/invitations'
  const writes = []
  const errors = []
  const items = []
  let link
  page.on('pageerror', error => errors.push(error.message))
  await page.route('**/*', route => {
    const req = route.request()
    const { pathname: name, searchParams } = new URL(req.url())
    const json = data => route.fulfill({ json: data })
    if (!name.startsWith('/bff/')) {
      return route.fulfill({ path: path.join(__dirname, '../dist-invitation', name.startsWith('/assets/') ? name : 'index.html') })
    }
    if (name === '/bff/admin/session') return route.fulfill({
      json: { authenticated: true, entry: 'tenant', role: 'TENANT_ADMIN', tenant_id, tenant_name: '测试企业' },
      headers: { 'X-CSRF-Token': 'test' },
    })
    if (name === '/bff/admin/invitation-products') return json(products)
    if (req.method() === 'GET') {
      const status = searchParams.get('status')
      const rows = name === base ? items.filter(i => !status || i.status === status) : []
      return json({ items: rows, page: 1, size: 20, total: rows.length })
    }
    writes.push([name, req.method(), req.postDataJSON(), req.headers()['x-csrf-token']])
    if (name.endsWith('/resend') || name.endsWith('/revoke')) {
      items[0].status = 'REVOKED'
      if (name.endsWith('/revoke')) return route.fulfill({ status: 204 })
    }
    const invitation = { invitation_id: crypto.randomUUID(), tenant_id, status: 'PENDING', member_name: '小青',
      phone_masked: '138****0000', target_product_id: product_id, expires_at: 1900000000, created_at: 1899395200 }
    items.unshift(invitation)
    link = 'https://auth.iam.test/invite#invitation_token=' + crypto.randomUUID()
    return json({ invitation, invitation_url: link })
  })
  const click = name => page.getByRole('button', { name, exact: true }).click()
  const label = name => page.getByLabel(name, { exact: true })
  const see = text => page.getByText(text).first().waitFor()
  await page.goto('https://admin.iam.test/tenant/members')
  await see('企业成员')
  assert.equal(await page.getByRole('button', { name: '添加成员' }).count(), 0)
  await click('邀请成员')
  await label('手机号').waitFor()
  await click('取消')
  await click('企业成员')
  await click('邀请记录')
  await click('邀请成员')
  await label('手机号').fill('+86 138 0000 0000')
  await label('成员姓名（选填）').fill(' 小青 ')
  const target = page.getByRole('dialog').getByRole('combobox')
  await target.selectOption({ label: '填报 · FORM_B' })
  assert.deepEqual(await target.locator('option').allTextContents(), ['仅加入企业', '填报 · FORM_A', '填报 · FORM_B'])
  assert.equal(await target.inputValue(), product_id)
  await click('生成邀请链接')
  const targetSummary = page.getByRole('dialog').getByText('138****0000 · 填报 · FORM_B', { exact: true })
  await targetSummary.waitFor()
  await click('复制链接')
  assert.equal(await page.evaluate(() => window.copied), link)
  assert.deepEqual(writes, [[base, 'POST', { phone: '13800000000', member_name: '小青', target_product_id: product_id }, 'test']])
  await click('复制文案')
  const text = await page.evaluate(() => window.copied)
  assert.ok(text.includes('测试企业') && text.endsWith(link) && !text.includes('13800000000'))
  await click('关闭')
  assert.ok(!(await page.locator('body').innerText()).includes(link))
  await page.getByRole('cell', { name: '填报 · FORM_B', exact: true }).waitFor()
  const first = items[0].invitation_id
  await click('重新生成')
  await targetSummary.waitFor()
  await click('重新生成链接')
  await see('邀请链接已生成')
  await targetSummary.waitFor()
  assert.equal(writes[1][0], base + '/' + first + '/resend')
  assert.notEqual(first, items[0].invitation_id)
  await click('关闭')
  await click('撤销')
  await targetSummary.waitFor()
  await click('撤销邀请')
  await see('共 2 条')
  assert.equal(writes[2][0], base + '/' + items[0].invitation_id + '/revoke')
  await label('邀请状态').selectOption('PENDING')
  await see('暂无匹配记录')
  await label('邀请状态').selectOption('REVOKED')
  await see('共 2 条')
  assert.equal(await page.locator('tbody button').count(), 0)

  // 邀请验收构建中，个人账号自助找回，租户专用账号仍保留平台核验重置。
  await page.route('**/bff/admin/session', route => route.fulfill({
    json: { authenticated: true, entry: 'platform', role: 'PLATFORM_ADMIN', tenant_id: null, tenant_name: null },
    headers: { 'X-CSRF-Token': 'test' },
  }))
  const accounts = [
    { account_id: crypto.randomUUID(), account_type: 'PERSONAL', display_name: '受邀员工', status: 'ACTIVE' },
    { account_id: crypto.randomUUID(), account_type: 'TENANT_ADMIN', display_name: '专用管理员', status: 'ACTIVE' },
  ]
  await page.route('**/bff/admin/api/admin/accounts?*', route => route.fulfill({
    json: { items: accounts, page: 1, size: 20, total: accounts.length },
  }))
  await page.goto('https://admin.iam.test/platform/accounts')
  const employee = page.getByRole('row').filter({ hasText: '受邀员工' })
  const administrator = page.getByRole('row').filter({ hasText: '专用管理员' })
  await employee.waitFor()
  assert.equal(await employee.getByRole('button', { name: '重置密码' }).count(), 0)
  await administrator.getByRole('button', { name: '重置密码' }).waitFor()
  console.log('PASS 邀请构建个人账号和租户专用账号的密码恢复入口')
  assert.deepEqual(errors, [])
  console.log('PASS 创建、两种复制、重新生成、撤销、状态筛选')
}

;(async () => {
  const browser = await chromium.launch({ channel: 'chrome' })
  try { await exercise(browser) } finally { await browser.close() }
})().catch(error => { console.error(error); process.exitCode = 1 })
