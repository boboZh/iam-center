const path = require('node:path')
const assert = require('node:assert/strict')

module.exports = async function products(browser) {
  const context = await browser.newContext()
  const tenant_id = crypto.randomUUID()
  const product_id = crypto.randomUUID()
  const url = 'https://admin.iam.test/tenant/products'
  const base = '/bff/admin/api/admin/tenants/' + tenant_id
  const list = base + '/subscribed-products'
  const product = { product_id, product_code:'FORM', product_name:'智能填报', starts_at:1, expires_at:null }
  function person(display_name, disabled = false) {
    return { membership_id:crypto.randomUUID(), account_id:crypto.randomUUID(), display_name,
      phone_masked:'138****1234', account_status:'ACTIVE', membership_status:disabled ? 'DISABLED' : 'ACTIVE',
      admin_candidate:!disabled, admin_version:2 }
  }
  const [paused, a, b, c] = [person('林禾', true), person('周岚'), person('徐明'), person('郑凯')]
  const people = [paused, a, b, c]
  let retained = [paused], version = 2
  let active = false, fail = false, conflict = false, unknown = false
  const errors = [], writes = []
  let releaseSearch
  const roster = () => ({ product_id, roster_version:version,
    items:retained.map(({ phone_masked, admin_candidate, ...row }) => row) })
  await context.route('**/*', route => {
    const request = route.request()
    const { pathname, searchParams } = new URL(request.url())
    const reply = (json, status = 200) => route.fulfill({ json, status })
    if (!pathname.startsWith('/bff/')) return route.fulfill({
      path:path.join(__dirname, '../dist', pathname.startsWith('/assets/') ? pathname : 'index.html'),
    })
    if (pathname === '/bff/admin/session') return route.fulfill({
      json:{ authenticated:true, role:'TENANT_ADMIN', entry:'tenant', tenant_id, tenant_name:'青禾商贸', display_name:'企业管理员' },
      headers:{ 'X-CSRF-Token':'test' },
    })
    if (pathname === list) return reply({ items:active ? [{ ...product, admin_count:retained.length }] : [] })
    if (pathname === base + '/members') {
      const page = Number(searchParams.get('page'))
      const term = searchParams.get('keyword')
      if (term === '旧查询') {
        return new Promise(resolve => {
          releaseSearch = () => resolve(reply({ page, size:20, total:1, items:[c] }))
        })
      }
      const items = term ? people.filter(row => row.display_name === term || row.phone_masked.endsWith(term))
        : page === 1 ? [a, c] : [b]
      return reply({ page, size:20, total:term ? items.length : 21, items })
    }
    if (pathname !== list + '/' + product_id + '/admins') return reply({}, 404)
    if (request.method() === 'GET') return fail ? reply({ code:'AUTH_STATE_UNAVAILABLE', message:'测试暂时不可用' }, 503) : reply(roster())
    assert.equal(request.method(), 'PUT')
    assert.equal(request.headers()['x-csrf-token'], 'test')
    const body = request.postDataJSON()
    writes.push(body)
    if (conflict) { conflict = false; version++; retained = [...retained, c] }
    if (version !== body.roster_version) return reply({ code:'RESOURCE_CONFLICT' }, 409)
    retained = people.filter(row => body.membership_ids.includes(row.membership_id))
    version++
    if (unknown) { unknown = false; return reply({ code:'INTERNAL_ERROR' }, 500) }
    return reply(roster())
  })
  const tab = async () => {
    const page = await context.newPage()
    page.setDefaultTimeout(4500)
    page.on('pageerror', e => errors.push(e.message))
    await page.goto(url)
    return page
  }
  const click = (page, name) => page.getByRole('button', { name, exact:true }).click()
  const check = (page, name) => page.getByRole('checkbox', { name }).check()
  const see = (page, text) => page.getByText(text).first().waitFor()
  const open = page => click(page, '管理产品管理员')
  const one = await tab()
  await see(one, '当前企业暂无生效中的产品')
  assert.equal(await one.getByText(/购买|历史订阅|业务权限/).count(), 0)
  active = true
  await click(one, '刷新')
  await open(one)
  await see(one, '暂停')
  await check(one, '周岚')
  await click(one, '下一页')
  await check(one, '徐明')
  await see(one, '已选 3 人')
  await click(one, '上一页')
  assert.ok(await one.getByRole('checkbox', { name:'周岚' }).isChecked())
  if (process.env.IAM_PAGE_EVIDENCE) await one.screenshot({ path:path.join(process.env.IAM_PAGE_EVIDENCE, 'roster.png') })
  fail = true
  await click(one, '保存名单')
  await see(one, '读取失败')
  assert.equal(writes.length, 0)
  fail = false
  await click(one, '重试读取')
  await click(one, '保存名单')
  await see(one, '名单已保存')
  assert.deepEqual(writes[0].membership_ids, [paused, a, b].map(row => row.membership_id))

  await open(one)
  await click(one, '清空选择')
  const two = await tab()
  await open(two)
  await two.getByRole('checkbox', { name:'周岚' }).uncheck()
  await click(two, '保存名单')
  await see(two, '名单已保存')
  await click(one, '撤销全部管理员')
  await see(one, '名单已更新')
  assert.equal(writes.length, 2)
  conflict = true
  await click(one, '撤销全部管理员')
  await see(one, '新增：郑凯')
  assert.equal(writes.length, 3)
  await see(one, '已选 1 人')
  await click(one, '清空选择')
  unknown = true
  await click(one, '撤销全部管理员')
  await see(one, '已回读名单')
  assert.equal(writes.length, 4)
  assert.deepEqual(retained, [])
  await click(one, '取消')
  await click(one, '指定产品管理员')
  await one.getByLabel('搜索成员').fill('旧查询')
  await Promise.all([one.waitForRequest(req => req.url().includes(encodeURIComponent('旧查询'))), click(one, '查询')])
  await one.getByLabel('搜索成员').fill('周岚')
  await click(one, '查询')
  await check(one, '周岚')
  const late = one.waitForResponse(res => res.url().includes(encodeURIComponent('旧查询')))
  releaseSearch()
  await (await late).finished()
  await click(one, '保存名单')
  await see(one, '名单已保存')
  assert.deepEqual(retained, [a])
  product.expires_at = Math.floor(Date.now() / 1000) + 2
  await click(one, '刷新')
  await open(one)
  await see(one, '当前管理员')
  await see(one, '产品订阅已失效')
  assert.equal(await one.getByRole('dialog').count(), 0)
  await see(one, '当前企业暂无生效中的产品')
  product.expires_at = null
  await one.evaluate(() => window.dispatchEvent(new Event('focus')))
  await open(one)
  await see(one, '当前管理员 · 1 人')
  assert.ok(await one.getByRole('checkbox', { name:'周岚' }).isChecked())
  await one.setViewportSize({ width:390, height:844 })
  assert.ok(await one.getByRole('dialog').evaluate(el => el.scrollWidth <= el.clientWidth))
  if (process.env.IAM_PAGE_EVIDENCE) await one.screenshot({ path:path.join(process.env.IAM_PAGE_EVIDENCE, 'roster-mobile.png') })
  await click(one, '取消')

  // 同名的停用管理员不在候选首页，按手机号找到在册关系后只撤销这一人。
  const twin = { ...person('周岚', true), phone_masked:'139****7654' }
  people.push(twin)
  retained = [a, twin]
  version++
  await open(one)
  await see(one, '当前管理员 · 2 人')
  await one.getByRole('checkbox', { name:/周岚.*1234/ }).waitFor()
  await one.getByLabel('搜索成员').fill('7654')
  await click(one, '查询')
  await one.getByRole('button', { name:/撤销在册管理员.*周岚.*7654.*暂停/ }).click()
  assert.ok(await one.getByRole('checkbox', { name:/周岚.*1234/ }).isChecked())
  assert.equal(await one.getByRole('checkbox', { name:/周岚.*7654/ }).isChecked(), false)
  await one.getByLabel('搜索成员').fill('')
  await click(one, '查询')
  await click(one, '下一页')
  await see(one, '第 2 页')
  await see(one, '撤销 · 周岚（139****7654')
  await check(one, '徐明')
  await one.getByRole('button', { name:/取消新增徐明.*1234/ }).click()
  await click(one, '保存名单')
  await see(one, '名单已保存')
  assert.deepEqual(writes.at(-1).membership_ids, [a.membership_id])

  // 同一产品到期后续订。分别卡住旧提交、冲突回读和未知结果回读，在新提交期间释放。
  await one.clock.install()
  for (const status of [200, 409, 500]) {
    product.expires_at = Math.floor(await one.evaluate(() => Date.now()) / 1000) + 600
    await click(one, '刷新')
    await open(one)
    await check(one, '郑凯')
    let phase = 'old'
    const oldResponse = Promise.withResolvers()
    const newWrite = Promise.withResolvers()
    const admins = '**/subscribed-products/' + product_id + '/admins'
    const intercept = async route => {
      const put = route.request().method() === 'PUT'
      if (phase === 'old' && put && status !== 200) {
        phase = 'read'
        return route.fulfill({ status, json:{ code:status === 409 ? 'RESOURCE_CONFLICT' : 'INTERNAL_ERROR' } })
      }
      if ((phase === 'old' && put) || (phase === 'read' && !put)) {
        phase = 'new'
        oldResponse.resolve(route)
      } else if (phase === 'new' && put) {
        newWrite.resolve(route)
      } else return route.fallback()
    }
    await one.route(admins, intercept)
    await click(one, '保存名单')
    const lateRoute = await oldResponse.promise
    product.expires_at = null
    await one.clock.fastForward(600_000)
    await see(one, '产品订阅已失效')
    await open(one)
    await click(one, '下一页')
    await check(one, '徐明')
    await click(one, '保存名单')
    const pending = await newWrite.promise
    assert.deepEqual(pending.request().postDataJSON().membership_ids, [a.membership_id, b.membership_id])
    const arrived = one.waitForResponse(res => res.request() === lateRoute.request())
    await lateRoute.fulfill({ json:roster() })
    await (await arrived).finished()
    const dialog = one.getByRole('dialog')
    assert.ok(await dialog.getByRole('button', { name:'取消', exact:true }).isDisabled())
    assert.equal(await dialog.getByRole('status').count(), 0)
    assert.ok(await dialog.getByRole('checkbox', { name:'徐明' }).isChecked())
    await pending.fulfill({ status:400, json:{ code:'INVALID_REQUEST', message:'新提交返回' } })
    await see(one, '新提交返回')
    await click(one, '取消')
    await one.unroute(admins, intercept)
  }
  assert.deepEqual(errors, [])
  await context.close()
  console.log('PASS 产品管理员跨页、暂停、重试、两标签冲突、清空、未知结果、到期与恢复、同名撤销、过期响应隔离')
}
