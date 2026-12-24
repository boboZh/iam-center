module.exports = async ({page,label,text,click,check,assert}) => {
  const list = /\/tenants\/[^/]+\/subscriptions\?/
  const writes = []
  page.context().on('request', request => {
    if (request.method() === 'PUT' && request.url().includes('/subscriptions/')) writes.push(request)
  })
  const conflict = '订阅已变更，已刷新列表。请重新确认后操作。'
  async function openPending(action) {
    const tab = await page.context().newPage()
    await tab.goto(page.url())
    await tab.getByLabel('租户名称或编码').fill('青禾')
    await tab.getByRole('button',{name:'查询'}).click()
    await tab.getByText('共 1 条',{exact:true}).waitFor()
    const tenant = tab.getByRole('row').filter({hasText:'青禾'})
    await tenant.getByText('产品订阅').click()
    await tab.getByLabel('产品名称或编码').fill('A_SUB')
    await tab.getByRole('button',{name:'查询'}).click()
    await tab.getByText('共 1 条',{exact:true}).waitFor()
    const item = tab.getByRole('row').filter({hasText:'订阅专测'})
    await item.getByText(/2035/).waitFor()
    await item.getByText(action,{exact:true}).click()
    return {tab, item}
  }
  await page.getByRole('navigation').getByText('租户管理').click()
  await label('租户名称或编码').fill('青禾')
  await click('查询')
  await text('共 1 条')
  await page.getByRole('row').filter({hasText:'青禾'}).getByText('产品订阅').click()
  await label('产品名称或编码').fill('A_SUB')
  await click('查询')
  await text('共 1 条')
  const row = page.getByRole('row').filter({hasText:'订阅专测'})
  await row.getByText('开通',{exact:true}).click()
  await label('开始时间（UTC）').fill('2025-01-01T00:00')
  await label('截止时间（UTC）').fill('2024-01-01T00:00')
  assert.ok(await page.locator('dialog .primary').isDisabled())
  await label('截止时间（UTC）').fill('2035-01-01T00:00')
  await page.route(list, route => route.fulfill({status:503, json:{message:'读取订阅失败'}}), {times:1})
  await click('开通订阅')
  await page.getByRole('dialog').getByText('读取订阅失败').waitFor()
  assert.equal(writes.length,0)
  await click('开通订阅')
  await row.getByText(/2035/).waitFor()
  // 两份旧表单均基于同一条限期订阅，分别在停用后和永久续期后提交。
  const [adjust, disable] = await Promise.all([openPending('调整期限'),openPending('停用')])
  await adjust.tab.getByLabel('截止时间（UTC）').fill('2036-01-01T00:00')
  await row.getByText('停用').click()
  await click('停用订阅')
  await row.getByText('已停用').waitFor()
  await adjust.tab.getByRole('button',{name:'更新订阅'}).click()
  await adjust.tab.getByText(conflict).waitFor()
  await adjust.item.getByText('已停用').waitFor()
  await adjust.item.getByText(/2035/).waitFor()
  assert.equal(writes.length,2)
  await row.getByText('恢复').click()
  await label('有效期').selectOption({label:'永久'})
  await click('恢复订阅')
  await row.getByText(/永久有效/).waitFor()
  await disable.tab.getByRole('button',{name:'停用订阅'}).click()
  await disable.tab.getByText(conflict).waitFor()
  await disable.item.getByText(/永久有效/).waitFor()
  await disable.item.getByText('调整期限').waitFor()
  assert.equal(writes.length,3)
  assert.deepEqual(writes.map(request => request.postDataJSON().expected_version),[0,1,2])
  await disable.tab.close()

  // 暂缓刷新，确认重读不能并发启动，放行后仍在检索结果中展示最新订阅。
  let release
  const pending = new Promise(resolve => { release = resolve })
  let reads = 0
  await adjust.tab.route(list, async route => {
    reads++
    await pending
    await route.continue()
  })
  const reload = adjust.tab.getByRole('button',{name:'重新读取订阅'})
  try {
    await adjust.tab.getByRole('button',{name:'刷新列表'}).click()
    await adjust.tab.getByText('正在读取订阅…').waitFor()
    assert.ok(await reload.isDisabled())
    await reload.evaluate(button => button.click())
  } finally { release() }
  await adjust.item.getByText(/永久有效/).waitFor()
  assert.equal(reads,1)
  assert.equal(await adjust.tab.getByLabel('产品名称或编码').inputValue(),'A_SUB')
  await adjust.tab.close()
  await click('重新读取订阅')
  await row.getByText(/永久有效/).waitFor()
  assert.equal(await label('产品名称或编码').inputValue(),'A_SUB')
  await check('subscriptions')
}
