module.exports = async ({page,click,label,text,check,assert}) => {
  await page.getByRole('navigation').getByText('成员管理').click()
  assert.equal(await page.locator('nav a[href^="/platform"]').count(),0)
  const admin = page.getByRole('row').filter({hasText:'租户管理员'})
  await admin.getByText('唯一管理员').waitFor()
  assert.equal(await admin.count(),1)
  assert.equal(await admin.getByRole('button').count(),0)
  const row = page.getByRole('row').filter({hasText:'成员专测'})
  const submit = name => page.getByRole('dialog').getByRole('button',{name,exact:true}).click()
  const add = async () => {
    await click('添加成员')
    await label('手机号').fill('13500001111')
    await label('成员名称（选填）').fill('成员专测')
    await submit('添加成员')
  }
  await add()
  assert.equal(await label('登录账号').inputValue(),'13500001111')
  await click('关闭')
  assert.equal(await page.getByRole('button',{name:/设为管理员|撤销管理员/}).count(),0)
  await row.getByText('编辑',{exact:true}).click()
  await label('企业内称呼').fill('成员专测新称呼')
  await submit('保存')
  await row.filter({hasText:'成员专测新称呼'}).waitFor()
  for (const [op,confirm,after] of [['禁用','禁用成员','已禁用'],['恢复','恢复成员','正常'],['移除','移除成员','已移除']]) {
    await row.getByText(op,{exact:true}).click()
    await submit(confirm)
    await row.getByText(after,{exact:true}).waitFor()
  }
  await add()
  await text('已加入本租户，已有账号沿用原密码。')
  assert.equal(await label('初始密码').count(),0)
  await row.getByText('普通成员').waitFor()
  await check('members')
}
