module.exports = async ({page,input,text,click,check,assert}) => {
  const writes = []
  page.on('request', r => {
    if(r.method()==='POST' && r.url().includes('/auth-state/')) writes.push(r.postDataJSON())
  })
  await page.getByRole('navigation').getByText('授权状态运维').click()
  await text('重试补偿')
  await text('恢复保护')
  await check('operations')
  // 其他页面用例也可能留下待补偿记录，只操作本用例创建的两条。
  const { retry, recover } = input.fixtures
  for (const [key,open,submit,done] of [
    [retry,'重试补偿','确认重试','补偿重试成功'],
    [recover,'恢复保护','确认恢复','已恢复保护状态'],
  ]) {
    const count = writes.length
    const action = page.getByRole('row').filter({ hasText:key }).getByRole('button', { name:open, exact:true })
    await action.click()
    await click('取消')
    assert.equal(writes.length,count)
    await action.click()
    await click(submit)
    await text(done)
    assert.equal(writes.length,count+1)
    assert.equal(writes[count].state_key,key)
  }
  assert.deepEqual(Object.keys(writes[0]),['state_key'])
  assert.deepEqual(Object.keys(writes[1]).sort(),['operation_id','state_key'])
  assert.notEqual(writes[0].state_key,writes[1].state_key)
}
