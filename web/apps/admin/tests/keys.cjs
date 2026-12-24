module.exports = async ({page,click,text,check,assert}) => {
  await page.getByRole('navigation').getByText('签名密钥').click()
  const active = page.getByRole('row').filter({hasText:'签名中'}).locator('td').first()
  const first = await active.innerText()
  await click('轮换签名密钥')
  await click('取消')
  assert.equal(await active.innerText(),first)
  await click('轮换签名密钥')
  await click('确认轮换')
  await text('仅验签')
  await page.getByText(/轮换成功/).waitFor()
  assert.notEqual(await active.innerText(),first)
  await check('keys')
}
