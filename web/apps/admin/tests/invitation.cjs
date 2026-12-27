const { randomBytes, createHash } = require('node:crypto')
const { setTimeout: wait } = require('node:timers/promises')

module.exports = async ({ page, input, click, label, text, check, assert }) => {
  const origin = 'https://auth.iam.test:' + input.httpsPort
  // 验证复制内容，不读写本机剪贴板。
  await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
    value: { writeText: async value => { window.copied = value } },
  }))
  await page.getByRole('navigation').getByText('成员管理').click()
  await text('唯一管理员')
  assert.equal(await page.getByText('添加成员').count(), 0)
  await click('邀请成员')
  await label('手机号').fill(input.number)
  await label('成员姓名（选填）').fill('入企联调')
  const target = page.getByRole('dialog').locator('input[type="checkbox"][value="' + input.product + '"]')
  await target.waitFor()
  assert.ok(await target.isChecked())
  assert.equal(await page.getByRole('dialog').getByText(/指定产品管理员/).count(), 0)
  assert.ok(await page.getByLabel('无入口产品 · NO_ENTRY').isChecked())
  await click('生成邀请链接')
  await click('复制链接')
  await text('链接已复制')
  const invitation = await page.evaluate(() => window.copied)
  assert.ok(invitation.startsWith(origin + '/invite#invitation_token='))
  await click('复制文案')
  assert.ok(await page.evaluate(url => window.copied.endsWith(url), invitation))
  await click('关闭')
  await check('invitation-records')

  // 管理员本人使用同一链接不能代替员工入企，也不应消费邀请。
  const wrongAccount = await page.context().newPage()
  await wrongAccount.goto(invitation)
  await wrongAccount.getByText(/已登录的账号未绑定手机号/).waitFor()
  await wrongAccount.getByRole('button', { name: '退出当前账号，以受邀手机号验证加入' }).waitFor()
  assert.equal(await wrongAccount.getByRole('button', { name: '确认加入' }).count(), 0)
  await wrongAccount.close()

  const employee = await page.context().browser().newContext({ ignoreHTTPSErrors: true })
  employee.setDefaultTimeout(8000)
  let tab = await employee.newPage()
  const button = name => tab.getByRole('button', { name, exact: true }).click()
  const fill = (name, value) => tab.getByLabel(name, { exact: true }).fill(value)
  const see = value => tab.getByText(value, { exact: true }).first().waitFor()
  const sms = async () => {
    const sent = tab.waitForResponse(r => r.url() === origin + '/api/auth/sms/send')
    await button('获取验证码')
    assert.equal((await sent).status(), 204)
    await fill('短信验证码', await input.readSms())
  }
  const newPassword = async secret => {
    await fill('新密码', secret)
    await fill('确认新密码', secret)
  }

  // 模拟产品页面和 BFF。实际请求 IAM 授权、兑换，客户端凭证仅留在 Node 进程。
  const business = input.business
  let verifier
  const authorize = context => {
    verifier = randomBytes(32).toString('base64url')
    const params = new URLSearchParams({ ...business, nonce: crypto.randomUUID(), state: crypto.randomUUID(),
      code_challenge: createHash('sha256').update(verifier).digest('base64url') })
    if (context) params.set('invitation_context', context)
    return origin + '/oauth2/authorize?' + params
  }
  let membershipId
  const exchange = async start => {
    await tab.waitForURL('https://app.test/callback?*')
    const query = new URL(tab.url()).searchParams
    assert.ok(query.get('state') === new URL(start).searchParams.get('state'))
    const auth = Buffer.from(business.client_id + ':' + input.clientSecret).toString('base64')
    const result = await fetch('http://127.0.0.1:' + input.serverPort + '/oauth2/token', {
      method: 'POST', headers: { Authorization: 'Basic ' + auth },
      body: new URLSearchParams({ grant_type: 'authorization_code', redirect_uri: business.redirect_uri,
        code_verifier: verifier, code: query.get('code') }),
    })
    assert.equal(result.status, 200)
    const tokens = await result.json()
    assert.equal(tokens.tenant_id, input.tenant)
    assert.match(tokens.membership_id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    assert.equal(tokens.membership_version, 1)
    membershipId ??= tokens.membership_id
    assert.equal(tokens.membership_id, membershipId)
  }

  await tab.goto(invitation)
  await see('加入tenant')
  assert.ok(tab.url() === origin + '/invite')
  await sms()
  await button('确认加入')
  await see('已加入tenant')
  await see('入口暂不可用，请联系管理员')
  assert.equal(tab.url(), origin + '/invite')
  const opened = employee.waitForEvent('page')
  await tab.getByRole('link', { name: /进入/ }).click()
  tab = await opened
  await tab.waitForURL('https://app.test/start#*')
  const context = await tab.evaluate(() => {
    const params = new URLSearchParams(location.hash.slice(1))
    history.replaceState(null, '', location.pathname)
    return params.get('invitation_context')
  })
  assert.ok(/^[A-Za-z0-9_-]{43}$/.test(context))
  const directed = authorize(context)
  await tab.goto(directed)
  await exchange(directed)
  await tab.goto(origin + '/change-password')
  await see('首次设置密码')
  // 测试配置将同号跨用途的重发窗口缩短为一秒。
  await wait(1100)
  await sms()
  await newPassword(input.replacement)
  await button('确认设置')
  await see('密码已设置')

  for (const bySms of [false, true]) {
    const start = authorize()
    await tab.goto(start)
    await fill('手机号', input.number)
    if (bySms) {
      await wait(1100)
      await sms()
    } else {
      await button('密码登录')
      await fill('密码', input.replacement)
    }
    await button('登录')
    await exchange(start)
    await tab.goto(origin + '/logout')
    await button('确认退出')
    await see('已退出统一登录')
  }
  await tab.goto(authorize())
  await button('密码登录')
  await button('忘记密码？')
  await fill('手机号', input.number)
  await wait(1100)
  await sms()
  await newPassword(input.password)
  await button('确认重置')
  await see('密码已重置')
  await tab.goto(invitation)
  await tab.getByText(/邀请链接已失效/).waitFor()
  await employee.close()
  await click('企业成员')
  await page.getByRole('row').filter({ hasText: '入企联调' }).getByText('普通成员').waitFor()
}
