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
  await label('用户名或手机号').fill(input.identifier)
  await label('密码').fill(input.password)
  await click('登录')
  await page.waitForURL(admin + '/' + entry)
  await page.locator('nav').waitFor()
  if (scenario === 'entry' || scenario === 'tenant-entry') {
    await page.goto(admin + (entry === 'platform' ? '/tenant' : '/platform'))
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
    if (r.url().startsWith(admin)) assert.ok(!r.url().startsWith(admin + '/api/'))
  }
}
