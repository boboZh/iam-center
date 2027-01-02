const assert = require('node:assert/strict')
const path = require('node:path')

module.exports = async (page, input, portal, layout) => {
  const admin = new URL(input.params.redirect_uri).origin
  const entry = input.params.scope.split(' ')[1]
  const scenario = input.scenario.slice(6)
  const button = name => page.getByRole('button', { name, exact: true })
  const click = name => button(name).click()
  const text = value => page.getByText(value, { exact: true }).first().waitFor()
  const label = name => page.getByLabel(name, { exact: true })
  const shot = async name => {
    if (process.env.ADMIN_SCREENSHOTS) await page.screenshot({ path: path.join(process.env.ADMIN_SCREENSHOTS, name + '.png') })
  }
  const check = async name => {
    await shot(name)
    await layout(page, name)
    await page.setViewportSize({width:1280,height:800})
  }
  const requests = []
  page.on('request', r => requests.push(r))
  await page.goto(admin + '/')
  const choice = page.getByRole('button', {name: entry === 'platform' ? /平台管理/ : /租户管理/})
  await choice.waitFor()
  if (scenario === 'entry') await check('entry')
  await choice.click()
  await label('用户名').fill(input.identifier)
  await label('密码').fill(input.password)
  await click('登录')
  await page.waitForURL(admin + '/' + entry)
  await page.locator('nav').waitFor()
  if (scenario === 'workspace') {
    await page.locator('nav').getByText('角色与委派').click()
    await click('新建角色')
    await page.getByLabel('范围策略').selectOption('TENANT')
    await page.getByRole('checkbox', { name:/查看组织与门店/ }).check()
    assert.equal(await page.locator('option[value=SELF]').count(), 0)
    await page.getByLabel('角色名称').fill('组织受托人')
    await check('roles')
    await click('创建角色')
    await text('已保存角色设置')
    await click('全企持有人')
    await text('暂无持有人')
    const employee = async () => {
      await page.locator('nav').getByText('成员管理').click()
      await click('归属与管辖')
      await page.locator('.org-item').filter({hasText:'授权专测'}).click()
    }
    await employee()
    await click('新增授权')
    await page.getByLabel('分配角色').selectOption({label:'组织受托人'})
    await click('预览授权影响')
    await page.getByText(/人员抽样.*授权专测/).waitFor()
    await click('确认提交')
    await text('角色授权已更新')
    await click('编辑范围')
    await click('取消')
    await page.locator('nav').getByText('角色与委派').click()
    await page.getByRole('button',{name:/组织受托人/}).click()
    await click('全企持有人')
    await page.locator('.org-row').filter({hasText:'授权专测'}).waitFor()
    await employee()
    await click('撤销')
    await text('影响预览')
    await click('确认提交')
    await text('角色授权已更新')
    await text('暂无可见授权')
    assert.equal(requests.some(r => r.url().includes('/subscribed-products')), false)
  } else if (scenario === 'entry' || scenario === 'tenant-entry') {
    if (scenario === 'entry') {
      const start = requests.length
      const current = async (path, title) => {
        await page.waitForURL(admin + path)
        await page.locator('header').getByRole('heading', {name:title, exact:true}).waitFor()
        assert.equal(await page.locator('nav [aria-current="page"]').innerText(), title)
        assert.ok((await page.title()).startsWith(title + ' · '))
        // 标题先于列表更新。等查询完成再导航，避免请求被中断后收尾的 allHeaders() 一直等待。
        await page.getByText(/^共 \d+ 条$/).waitFor()
      }
      await page.locator('.shortcuts').getByText('租户管理').click()
      await current('/platform/tenants', '租户管理')
      await page.locator('nav').getByText('产品目录').click()
      await current('/platform/products', '产品目录')
      await page.goBack()
      await current('/platform/tenants', '租户管理')
      await page.goForward()
      await current('/platform/products', '产品目录')
      const navigation = requests.slice(start)
      assert.equal(navigation.filter(r => r.isNavigationRequest()).length, 0)
      assert.equal(navigation.filter(r => r.url() === admin + '/bff/admin/session').length, 0)
    }
    // 暂停首次会话响应，确认登录状态未知时不会先展示入口选择。
    let resume
    const pending = new Promise(resolve => { resume = resolve })
    await page.route(admin + '/bff/admin/session', async route => {
      await pending
      await route.continue()
    }, {times:1})
    try {
      await page.goto(admin + (entry === 'platform' ? '/tenant' : '/platform'))
      await page.getByRole('status').waitFor()
      assert.equal(await page.getByText('选择管理入口').count(), 0)
    } finally { resume() }
    await page.locator('nav').waitFor()
    assert.equal(page.url(),admin + '/' + entry)
    await text(entry === 'platform' ? '平台管理员' : '租户管理员')
    await page.waitForFunction(() => document.querySelector('nav use')?.getBBox().width > 0)
    assert.ok(await page.locator('.brand').evaluate(node => node.offsetHeight < 44))
    await check(scenario + '-home')
    // 请求未抵达服务端时不能断言会话已撤销。重新加载后应仍能正常退出。
    const all = entry === 'tenant'
    const url = admin + (all ? '/bff/admin/logout-all' : '/bff/admin/logout')
    await page.route(url, route => route.abort('internetdisconnected'), {times:1})
    await page.locator('.identity').click()
    await click(all ? '退出全部设备' : '退出当前会话')
    await page.getByRole('alert').filter({hasText:'未能确认退出结果'}).waitFor()
    assert.equal(await page.getByText(/登录已失效/).count(),0)
    await click('重新加载')
    await page.locator('nav').waitFor()
    await page.locator('.identity').click()
    if (entry === 'platform') {
      await click('退出当前会话')
      await click('确认退出')
      await text('已退出统一登录')
      assert.equal(page.url(), portal + '/logout')
    } else {
      await click('退出全部设备')
      await text('已退出全部设备')
    }
    assert.ok(!(await page.context().cookies(admin)).some(c => c.name === '__Host-iam-admin'))
  } else {
    await require('./' + scenario + '.cjs')({page, input, click, button, label, text, check, shot, assert})
  }
  for (const r of requests) {
    assert.ok(!r.url().includes('/oauth2/token') && !(await r.allHeaders()).authorization)
    const url = new URL(r.url())
    if (url.origin === admin && url.pathname.startsWith('/api/')) {
      assert.ok(url.pathname === '/api/v2/workspace' || url.pathname === '/api/v2/workspace/choices'
        || /^\/api\/v2\/tenants\/[0-9a-f-]{36}\//.test(url.pathname))
    }
    assert.ok(!url.pathname.startsWith('/internal/'))
  }
}
