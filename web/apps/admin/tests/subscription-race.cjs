module.exports = async ({page,assert}) => {
  const item = tab => tab.getByRole('row').filter({hasText:'并发专测'})
  const click = (tab, name) => tab.getByRole('button',{name,exact:true}).click()
  const put = request => request.method() === 'PUT' && request.url().includes('/subscriptions/')
  const writes = []
  page.context().on('request', request => {
    if (put(request)) writes.push(request.postDataJSON().expected_version)
  })
  async function open(tab) {
    await tab.getByLabel('租户名称或编码').fill('云杉并发')
    await click(tab,'查询')
    await tab.getByText('共 1 条',{exact:true}).waitFor()
    await tab.getByRole('row').filter({hasText:'云杉并发'}).getByText('产品订阅').click()
    await tab.getByLabel('产品名称或编码').fill('并发专测')
    await click(tab,'查询')
    await tab.getByText('共 1 条',{exact:true}).waitFor()
    await item(tab).getByText(/2035/).waitFor()
  }

  await page.getByRole('navigation').getByText('租户管理').click()
  const other = await page.context().newPage()
  await other.goto(page.url())
  await Promise.all([open(page),open(other)])

  // 让第一页先通过提交前复查，只延迟其 PUT，等另一页的真实写入完成后再发往 BFF。
  async function delayWrite(action, winner) {
    let release
    const pending = new Promise(resolve => { release = resolve })
    await page.route(/\/subscriptions\/[^/?]+$/, async route => {
      await pending
      await route.continue()
    }, {times:1})
    let result
    try {
      await Promise.all([page.waitForRequest(put), click(page,action)])
      await winner()
      result = page.waitForResponse(r => put(r.request()))
    } finally { release() }
    const response = await result
    assert.equal(response.status(),409)
    assert.equal((await response.json()).code,'RESOURCE_CONFLICT')
    await page.getByText(/订阅写入冲突/).waitFor()
    assert.equal(await page.getByRole('dialog').count(),0)
    assert.equal(await page.getByLabel('产品名称或编码').inputValue(),'并发专测')
  }

  await click(page,'调整期限')
  await page.getByLabel('截止时间（UTC）').fill('2037-01-01T00:00')
  await delayWrite('更新订阅', async () => {
    await click(other,'停用')
    await click(other,'停用订阅')
    await item(other).getByText('已停用').waitFor()
  })
  await item(page).getByText('已停用').waitFor()
  await item(page).getByText(/2035/).waitFor()
  assert.deepEqual(writes,[1,1])

  await click(other,'恢复')
  await click(other,'恢复订阅')
  await item(other).getByText('调整期限').waitFor()
  await click(page,'重新读取订阅')
  await item(page).getByText('调整期限').waitFor()
  await click(page,'停用')
  await delayWrite('停用订阅', async () => {
    await click(other,'调整期限')
    await other.getByLabel('截止时间（UTC）').fill('2036-01-01T00:00')
    await click(other,'更新订阅')
    await item(other).getByText(/2036/).waitFor()
  })
  await item(page).getByText('调整期限').waitFor()
  await item(page).getByText(/2036/).waitFor()
  assert.deepEqual(writes,[1,1,2,3,3])
  await other.close()
}
