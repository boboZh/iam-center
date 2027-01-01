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
  const member = {
    membership_id: crypto.randomUUID(), account_id: crypto.randomUUID(), membership_version: 3,
    member_name: '在职员工', display_name: '在职员工', phone_masked: '138****0012',
    iam_role: 'MEMBER', joined_at: 1899395200, member_status: 'ACTIVE', admin_candidate: true,
  }
  const history = { ...member, membership_id: crypto.randomUUID(), member_status: 'REMOVED',
    display_name: '既往记录', admin_candidate: false }
  const disabled = { ...member, account_id: crypto.randomUUID(), membership_id: crypto.randomUUID(),
    membership_version: 7, display_name: '暂停员工', member_status: 'DISABLED', admin_candidate: false }
  const changes = []
  let link
  page.on('pageerror', error => errors.push(error.message))
  await page.route('**/*', route => {
    const req = route.request()
    const { pathname: name, searchParams } = new URL(req.url())
    const json = data => route.fulfill({ json: data })
    if (!name.startsWith('/bff/')) {
      return route.fulfill({ path: path.join(__dirname, '../dist', name.startsWith('/assets/') ? name : 'index.html') })
    }
    if (name === '/bff/admin/session') return route.fulfill({
      json: { authenticated: true, entry: 'tenant', role: 'TENANT_ADMIN', tenant_id, tenant_name: '测试企业' },
      headers: { 'X-CSRF-Token': 'test' },
    })
    if (name === '/bff/admin/invitation-products') return json(products)
    if (req.method() === 'GET') {
      if (name === root + '/members') return json({ items: [member, history, disabled], page: 1, size: 20, total: 3 })
      const status = searchParams.get('status')
      const rows = name === base ? items.filter(i => !status || i.status === status) : []
      return json({ items: rows, page: 1, size: 20, total: rows.length })
    }
    if (name.startsWith(root + '/memberships/')) {
      changes.push([name, req.method(), searchParams.toString(), req.postData()])
      if (name.endsWith(disabled.membership_id)) {
        disabled.member_status = 'REMOVED'
        return route.fulfill({ status: 204 })
      }
      return route.fulfill({ status: 409, json: { code: 'RESOURCE_CONFLICT', message: 'conflict' } })
    }
    writes.push([name, req.method(), req.postDataJSON(), req.headers()['x-csrf-token']])
    if (name.endsWith('/resend') || name.endsWith('/revoke')) {
      items[0].status = 'REVOKED'
      if (name.endsWith('/revoke')) return route.fulfill({ status: 204 })
    }
    const invitation = { invitation_id: crypto.randomUUID(), tenant_id, status: 'PENDING', member_name: '小青',
      phone_masked: '138****0000', target_product_ids: products.map(p => p.product_id), expires_at: 1900000000, created_at: 1899395200 }
    items.unshift(invitation)
    link = 'https://auth.iam.test/invite#invitation_token=' + crypto.randomUUID()
    return json({ invitation, invitation_url: link })
  })
  const click = name => page.getByRole('button', { name, exact: true }).click()
  const label = name => page.getByLabel(name, { exact: true })
  const see = text => page.getByText(text).first().waitFor()
  await page.goto('https://admin.iam.test/tenant/members')
  await page.getByRole('button',{name:'企业成员',exact:true}).waitFor()
  assert.equal(await page.getByText('归属与管辖',{exact:true}).count(),0)
  assert.equal(await page.getByText('组织与门店',{exact:true}).count(),0)
  await see('企业成员')
  assert.equal(await page.getByRole('button', { name: '添加成员' }).count(), 0)
  const oldRow = page.getByRole('row').filter({ hasText: '既往记录' })
  await oldRow.getByText('已移除').waitFor()
  assert.equal(await oldRow.getByRole('button').count(), 0)
  const warning = '移除后不可恢复，将立即下线其在本企业的所有会话并撤销产品管理员身份，建议业务交接完成后操作；如需暂停访问可先使用「禁用」'
  const dialog = page.getByRole('dialog')
  const rowFor = employee => page.getByRole('row').filter({ hasText: employee.display_name })
  const remove = employee => rowFor(employee).getByRole('button', { name: '移除' }).click()
  for (const employee of [member, disabled]) {
    await rowFor(employee).getByRole('button', { name: employee === member ? '禁用' : '恢复' }).click()
    assert.equal(await dialog.getByText(warning).count(), 0)
    await click('取消')
    await remove(employee)
    await dialog.getByText('确认移除员工「' + employee.display_name + '」？', { exact: true }).waitFor()
    await dialog.getByText(warning, { exact: true }).waitFor()
    await dialog.getByText('所属企业 · 测试企业').waitFor()
    assert.equal(await dialog.getByRole('button', { name: '取消' }).evaluate(el => el === document.activeElement), true)
    const confirm = dialog.getByRole('button', { name: '确认移除' })
    assert.equal(await confirm.evaluate(el => getComputedStyle(el).backgroundColor), 'rgb(177, 44, 54)')
    await click('取消')
    await remove(employee)
    await page.keyboard.press('Escape')
    await dialog.waitFor({ state: 'hidden' })
    assert.deepEqual(changes, [])
  }
  await remove(member)
  const previousId = member.membership_id
  member.membership_id = crypto.randomUUID()
  member.membership_version = 1
  await click('确认移除')
  await see('操作冲突')
  await click('取消')
  await remove(disabled)
  await dialog.getByRole('button', { name: '确认移除' }).evaluate(button => {
    button.click()
    button.click()
  })
  await rowFor(disabled).getByText('已移除').waitFor()
  assert.deepEqual(changes, [
    [root + '/memberships/' + previousId, 'DELETE', 'expected_version=3', null],
    [root + '/memberships/' + disabled.membership_id, 'DELETE', 'expected_version=7', null],
  ])
  assert.deepEqual(writes, [])
  console.log('PASS 历史只读、移除提示与焦点、取消和关闭、旧页冲突、禁用成员仅移除一次')
  await click('邀请成员')
  await label('手机号').waitFor()
  assert.ok(await label('填报 · FORM_A').isChecked())
  assert.ok(await label('填报 · FORM_B').isChecked())
  await label('填报 · FORM_A').uncheck()
  assert.equal(await page.getByRole('checkbox', { checked: true }).count(), 1)
  await label('填报 · FORM_B').uncheck()
  assert.equal(await page.getByRole('checkbox', { checked: true }).count(), 0)
  const generate = dialog.getByRole('button', { name: '生成邀请链接' })
  assert.ok(await generate.isEnabled(), '手动全部取消仍可仅入企')
  await click('取消')
  await click('企业成员')
  await click('邀请记录')
  await click('邀请成员')
  await label('手机号').fill('+86 138 0000 0000')
  await label('成员姓名（选填）').fill(' 小青 ')
  await label('填报 · FORM_B').waitFor()
  assert.equal(await page.getByRole('checkbox', { checked: true }).count(), 2)
  await click('生成邀请链接')
  const targetSummary = page.getByRole('dialog').getByText('138****0000 · 填报 · FORM_A、填报 · FORM_B', { exact: true })
  await targetSummary.waitFor()
  await click('复制链接')
  assert.equal(await page.evaluate(() => window.copied), link)
  assert.deepEqual(writes, [[base, 'POST', { phone: '13800000000', member_name: '小青', target_product_ids: products.map(p => p.product_id) }, 'test']])
  await click('复制文案')
  const text = await page.evaluate(() => window.copied)
  assert.ok(text.includes('测试企业') && text.endsWith(link) && !text.includes('13800000000'))
  await click('关闭')
  assert.ok(!(await page.locator('body').innerText()).includes(link))
  await page.getByRole('cell', { name: '填报 · FORM_A、填报 · FORM_B', exact: true }).waitFor()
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

  // 首次读取失败和订阅变化后的刷新失败都不能把默认选择降为仅入企。
  const expiring = { ...products[0], product_id: crypto.randomUUID(), product_code: 'FORM_C' }
  let available = null
  await page.route('**/bff/admin/invitation-products', route => available === null
    ? route.fulfill({ status: 503, json: { message: '服务暂时不可用' } })
    : route.fulfill({ json: available }))
  await click('邀请成员')
  await label('手机号').fill('13800000001')
  await see('产品列表读取失败')
  assert.ok(await generate.isDisabled())
  available = [...products, expiring]
  await click('重试')
  await label('填报 · FORM_C').waitFor()
  assert.equal(await dialog.getByRole('checkbox', { checked: true }).count(), 3)
  await label('填报 · FORM_A').uncheck()

  const attempts = []
  await page.route('**' + base, route => {
    if (route.request().method() !== 'POST') return route.fallback()
    const ids = route.request().postDataJSON().target_product_ids
    attempts.push(ids)
    if (ids.includes(expiring.product_id)) {
      return route.fulfill({ status: 403, json: { code: 'PRODUCT_NOT_SUBSCRIBED' } })
    }
    return route.fulfill({ json: { invitation: { ...items[0], target_product_ids: ids }, invitation_url: link } })
  })
  available = null
  await generate.click()
  await see('产品列表读取失败')
  assert.ok(await generate.isDisabled())
  assert.deepEqual(attempts, [[product_id, expiring.product_id]])
  available = products
  await click('重试')
  await label('填报 · FORM_B').waitFor()
  assert.ok(await label('填报 · FORM_B').isChecked())
  assert.ok(!(await label('填报 · FORM_A').isChecked()))
  assert.equal(await label('填报 · FORM_C').count(), 0)
  await generate.click()
  await see('邀请链接已生成')
  assert.deepEqual(attempts[1], [product_id])
  await click('关闭')

  available = []
  await click('邀请成员')
  await see('当前企业暂无可选产品')
  assert.ok(await generate.isEnabled(), '成功读取空列表仍可仅入企')
  await click('取消')
  console.log('PASS 产品读取失败阻止新建，重试保留有效选择，空列表和手动全取消可提交')

  // 常规构建中，个人账号自助找回，租户专用账号仍保留平台核验重置。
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
  console.log('PASS 常规构建个人账号和租户专用账号的密码恢复入口')
  assert.deepEqual(errors, [])
  console.log('PASS 创建、两种复制、重新生成、撤销、状态筛选')
}

;(async () => {
  const browser = await chromium.launch({ channel: 'chrome' })
  try {
    await exercise(browser)
    await require('./subscribed-products.cjs')(browser)
    await require('./org.cjs')(browser)
  } finally { await browser.close() }
})().catch(error => { console.error(error); process.exitCode = 1 })
