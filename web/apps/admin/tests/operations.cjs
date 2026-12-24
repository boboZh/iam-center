module.exports = async ({page,text,click,check,assert}) => {
  const writes = []
  page.on('request', r => {
    if(r.method()==='POST' && r.url().includes('/auth-state/')) writes.push(r.postDataJSON())
  })
  await page.getByRole('navigation').getByText('授权状态运维').click()
  await text('重试补偿')
  await text('恢复保护')
  await check('operations')
  for (const [open,submit,done] of [['重试补偿','确认重试','补偿重试成功'],['恢复保护','确认恢复','已恢复保护状态']]) {
    const count = writes.length
    await click(open)
    await click('取消')
    assert.equal(writes.length,count)
    await click(open)
    await click(submit)
    await text(done)
    assert.equal(writes.length,count+1)
  }
  assert.deepEqual(Object.keys(writes[0]),['state_key'])
  assert.deepEqual(Object.keys(writes[1]).sort(),['operation_id','state_key'])
  assert.notEqual(writes[0].state_key,writes[1].state_key)
}
