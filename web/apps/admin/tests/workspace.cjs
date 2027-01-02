const path = require('node:path')
const assert = require('node:assert/strict')

function snapshot(request) {
  const headers=request.headers()
  return {url:request.url(),method:request.method(),body:request.postData(),
    key:headers['idempotency-key'],context:headers['x-context-version'],csrf:headers['x-csrf-token']}
}

function verifyRetry(attempts,context) {
  assert.equal(attempts.length,2)
  assert.ok(attempts[0].key)
  assert.equal(attempts[0].context,context)
  assert.deepEqual(attempts[1],attempts[0])
}

async function delegateRetry(browser,otherTabSwitches=0) {
  const context=await browser.newContext()
  const option={entry:'DELEGATE',tenant_id:crypto.randomUUID(),tenant_name:'青禾商贸',role_id:crypto.randomUUID(),role_name:'门店受托人'}
  const other={entry:'DELEGATE',tenant_id:crypto.randomUUID(),tenant_name:'远山商贸',role_id:crypto.randomUUID(),role_name:'区域受托人'}
  const receipt={...option,context_version:'3',available_actions:['member.read']}
  let current,otherTab
  let readbacks=0
  const attempts=[]
  const headers={'X-CSRF-Token':'workspace'}
  await context.route('**/*',route=>{
    const request=route.request()
    const {pathname}=new URL(request.url())
    if (pathname==='/api/v2/workspace/choices') {
      return route.fulfill({headers,json:{items:[option,other],context_version:current?.context_version || '2'}})
    }
    if (pathname==='/api/v2/workspace') {
      if (request.method()==='GET') {
        if (!current) return route.fulfill({status:404,json:{code:'NOT_FOUND'}})
        if (attempts.length===2) readbacks++
        return route.fulfill({headers,json:current})
      }
      if (request.frame().page()===otherTab) {
        const target=request.postDataJSON().tenant_id===other.tenant_id ? other : option
        current={...target,context_version:String(Number(current.context_version)+1),available_actions:[]}
        return route.fulfill({headers,json:current})
      }
      attempts.push(snapshot(request))
      if (attempts.length===1) current={...receipt,tenant_name:'青禾商贸新名称',available_actions:[]}
      if (attempts.length===1 || attempts.length===3) return route.abort()
      if (attempts.length===4) return route.fulfill({status:409,json:{code:'ROLE_CONTEXT_CHANGED'}})
      return route.fulfill({headers,json:receipt})
    }
    return route.fulfill({path:path.join(__dirname,'../../portal/dist',pathname.startsWith('/assets/') ? pathname : 'index.html')})
  })
  const page=await context.newPage()
  page.setDefaultTimeout(4500)
  await page.goto('https://portal.iam.test/workspace')
  await page.getByRole('button',{name:/门店受托人/}).click()
  await page.getByText(/操作结果未确认/).waitFor()
  assert.equal(attempts.length,1)
  if (otherTabSwitches) {
    otherTab=await context.newPage()
    otherTab.setDefaultTimeout(4500)
    await otherTab.goto('https://portal.iam.test/workspace')
    for (const target of [other,option].slice(0,otherTabSwitches)) {
      await otherTab.getByRole('button',{name:'切换工作区'}).click()
      await otherTab.getByRole('button',{name:target.role_name}).click()
      await otherTab.locator('header').filter({hasText:target.tenant_name}).waitFor()
    }
    await page.getByRole('button',{name:/按原请求重试/}).click()
    await page.getByRole('alert').filter({hasText:'工作区已变化'}).waitFor()
    assert.equal(readbacks,1)
    assert.equal(await page.locator('.delegate').count(),0)
    assert.equal(await page.getByRole('button',{name:/按原请求重试/}).count(),0)
    await page.getByRole('button',{name:'重新加载',exact:true}).click()
    await page.locator('header').filter({hasText:current.tenant_name}).waitFor()
    assert.equal(readbacks,2)
    verifyRetry(attempts,'2')
    await context.close()
    return
  }
  await page.getByRole('button',{name:/按原请求重试/}).click()
  await page.getByRole('button',{name:'切换工作区'}).waitFor()
  assert.equal(readbacks,1)
  await page.locator('header').getByText(/青禾商贸新名称/).waitFor()
  assert.equal(await page.getByRole('button',{name:'成员与授权'}).count(),0)
  verifyRetry(attempts,'2')
  assert.equal(attempts[0].method,'PUT')
  assert.deepEqual(JSON.parse(attempts[0].body),{tenant_id:option.tenant_id,role_id:option.role_id})
  await page.getByRole('button',{name:'切换工作区'}).click()
  await page.getByRole('button',{name:/门店受托人/}).click()
  await page.getByRole('button',{name:/按原请求重试/}).click()
  await page.getByRole('button',{name:'重新加载',exact:true}).waitFor()
  assert.equal(await page.getByRole('button',{name:/按原请求重试/}).count(),0)
  assert.notEqual(attempts[2].key,attempts[0].key)
  verifyRetry(attempts.slice(2),'3')
  await context.close()
}

module.exports = async function workspace(browser) {
  await delegateRetry(browser)
  await delegateRetry(browser,1)
  await delegateRetry(browser,2)
  const context = await browser.newContext()
  const tenant_id = crypto.randomUUID()
  const product_id = crypto.randomUUID()
  const template_id = crypto.randomUUID()
  const previousTemplate = crypto.randomUUID()
  const management = '00000000-0000-0000-0000-000000000001'
  const products = [{product_id:management,name:'公共管理'}, {product_id,name:'智能填报'}]
  const source = {id:crypto.randomUUID(),name:'区域主管',status:'ACTIVE',kind:'CUSTOM',revision:3}
  const target = {id:crypto.randomUUID(),name:'全企填报',status:'ACTIVE',kind:'CUSTOM',revision:1}
  const legacy = {id:crypto.randomUUID(),name:'旧管理角色',status:'ACTIVE',kind:'CUSTOM',revision:1}
  const member = {membership_id:crypto.randomUUID(),display_name:'小周',status:'ACTIVE'}
  const grant = {id:crypto.randomUUID(),role_id:target.id,product_id,revision:4,use_node_ids:[]}
  const previews = [], roleWrites = [], grantWrites = []
  const roleCreates=[], grantCreates=[]
  const created={...target,id:crypto.randomUUID(),name:'填报员副本'}
  const unexpected = [], errors = []
  await context.route('**/*', route => {
    const request = route.request()
    const {pathname} = new URL(request.url())
    const reply = (json,headers={}) => route.fulfill({json, headers:{'X-Policy-Revision':'2',...headers}})
    const conflict = () => route.fulfill({status:409,json:{code:'VERSION_CONFLICT'}})
    if (pathname==='/bff/admin/api/admin/tenants/'+tenant_id+'/members') return reply({items:[],page:1,size:20,total:0})
    if (pathname === '/bff/admin/session') return reply({
      authenticated:true, role:'TENANT_ADMIN', entry:'tenant',tenant_id,tenant_name:'青禾商贸',display_name:'企业管理员'
    }, {'X-CSRF-Token':'test','X-IAM-Workspace':'TENANT_ADMIN'})
    if (pathname === '/api/v2/workspace') return reply({
      entry:'TENANT_ADMIN',tenant_id,context_version:'3',available_actions:[]
    }, {'X-CSRF-Token':'test'})
    if (pathname.startsWith('/api/v2/tenants/'+tenant_id+'/') && request.headers()['x-context-version']==='3') {
      if (pathname.endsWith('/products')) return reply({items:products})
      if (pathname.endsWith('/roles') && request.method()==='POST') {
        roleCreates.push(snapshot(request))
        if (roleCreates.length<=2) return route.abort()
        return reply({resource_id:created.id})
      }
      if (pathname.endsWith('/roles/'+created.id)) return reply({...created,domains:JSON.parse(roleCreates[2].body).domains})
      if (pathname.endsWith('/members/'+member.membership_id+'/grants') && request.method()==='POST') {
        grantCreates.push(snapshot(request))
        if (grantCreates.length===1) return route.fulfill({status:500,json:{code:'INTERNAL_ERROR',request_id:'grant-create'}})
        return reply({resource_id:crypto.randomUUID()})
      }
      if (pathname.endsWith('/roles')) return reply({items:request.url().includes('product_id=') ? [target] : [source,legacy,target]})
      if (pathname.endsWith('/members')) return reply({items:[member]})
      if (pathname.endsWith('/members/'+member.membership_id+'/access')) return reply({...member,grants:[grant],
        policy_revision:2,affiliations:{belong_node_ids:[],manage_node_ids:[]}})
      if (pathname.endsWith('/preview') && request.method()==='POST') {
        previews.push(request.postDataJSON())
        return reply({policy_revision:2,affected_members:0,affected_stores:0,requires_relogin:false,affected_samples:[]})
      }
      if (pathname.endsWith('/roles/'+target.id+'/domains/'+product_id) && request.method()==='PUT') {
        roleWrites.push({revision:request.headers()['x-expected-revision'],body:request.postDataJSON()})
        if (roleWrites.length===1) {
          target.revision=2
          target.name='最新填报角色'
          return conflict()
        }
        return reply({resource_id:target.id})
      }
      if (pathname.endsWith('/grants/'+grant.id) && request.method()==='PUT') {
        grantWrites.push(request.headers()['x-expected-revision'])
        if (grantWrites.length===1) {
          grant.revision=5
          return conflict()
        }
        return reply({resource_id:grant.id})
      }
      if (pathname.endsWith('/holders')) return reply({items:[{display_name:'主管'}]})
      if (pathname.endsWith('/delegation')) return reply({assignable_roles:[]})
      for (const role of [source,target,legacy]) {
        if (pathname.endsWith('/roles/'+role.id)) return reply({...role,domains:[{
          product_id:role===target ? product_id : management,
          ...(role===target ? {template_id:previousTemplate} : {}),
          scope_type:role===target ? 'TENANT' : role===legacy ? 'SELF' : 'ORG_SUBTREE',permission_codes:['form.read']
        }]})
      }
      if (pathname.endsWith('/permissions')) return reply({items:[
        {permission_code:'form.read',name:'查看填报',module:'填报',configurable:true,clients:['WEB'],scope_kind:'STORE'}
      ]})
      if (pathname.endsWith('/templates')) return reply({items:pathname.includes(product_id) ? [
        {template_id,product_id,scope_type:'SELF',name:'填报员',permission_codes:['form.read']}
      ] : []})
    }
    if (pathname.startsWith('/bff/') || pathname.startsWith('/api/')) {
      unexpected.push(pathname)
      return route.fulfill({status:404,json:{}})
    }
    return route.fulfill({path:path.join(__dirname,'../dist', pathname.startsWith('/assets/') ? pathname : 'index.html')})
  })
  const page = await context.newPage()
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(4500)
  await page.goto('https://admin.iam.test/tenant/products')
  await page.locator('nav').getByText('角色与委派').click()
  assert.equal(await page.getByText(/产品管理员/).count(),0)
  await page.getByRole('button',{name:'新建角色'}).click()
  await page.getByLabel('范围策略').waitFor()
  assert.equal(await page.locator('option[value="SELF"]').count(),0)
  await page.getByLabel('产品域',{exact:false}).last().selectOption(product_id)
  await page.getByLabel('从标准模板复制').selectOption(template_id)
  assert.equal(await page.getByLabel('范围策略').inputValue(),'SELF')
  assert.equal(await page.getByLabel('角色名称').inputValue(),'填报员副本')
  assert.equal(await page.getByRole('checkbox',{name:/查看填报/}).isChecked(),true)
  const button = name => page.getByRole('button',{name})
  await button('创建角色').click()
  await button('放弃重试').waitFor()
  assert.equal(roleCreates.length,1)
  assert.ok(await page.getByLabel('角色名称').isDisabled())
  await button('放弃重试').click()
  await button('创建角色').click()
  await button(/按原请求重试/).waitFor()
  assert.equal(roleCreates.length,2)
  assert.notEqual(roleCreates[0].key,roleCreates[1].key)
  await button(/按原请求重试/).click()
  await page.getByText('已保存角色设置').waitFor()
  verifyRetry(roleCreates.slice(1),'3')
  await button(/区域主管/).click()
  await button('复制当前域为新角色').waitFor()
  assert.ok(await page.getByLabel('范围策略').isDisabled())
  await button('委派白名单').click()
  const forbidden = page.getByRole('checkbox',{name:'全企填报'})
  await forbidden.click()
  await page.getByText('仅全企业管理角色可以委派全企业业务角色。',{exact:false}).waitFor()
  assert.equal(await forbidden.isChecked(),false)
  await button(/旧管理角色/).click()
  await page.getByText(/原管理域.*已停止生效/).waitFor()
  await button('停用角色').waitFor()
  assert.equal(await button('委派白名单').count(),0)
  assert.equal(await page.getByLabel('范围策略').count(),0)

  // 旧来源已不在当前模板目录。预览和提交都须保留原引用，冲突只回读。
  await button(/全企填报/).click()
  const submit = async name => {
    await button(name).click()
    await button('确认提交').click()
  }
  await submit('预览权限变更')
  await page.getByText('冲突前原输入',{exact:false}).waitFor()
  assert.equal(await page.getByLabel('角色名称').inputValue(),'最新填报角色')
  assert.equal(await button('确认提交').count(),0)
  assert.equal(previews.length,1)
  assert.equal(roleWrites.length,1)
  assert.equal(previews[0].change.template_id,previousTemplate)
  assert.deepEqual(roleWrites[0].body,previews[0].change)
  await submit('预览权限变更')
  await page.getByText('已保存角色设置').waitFor()
  await button('复制当前域为新角色').waitFor()
  assert.deepEqual(roleWrites.map(w=>w.revision),['1','2'])
  assert.equal(roleWrites[1].body.template_id,previousTemplate)

  await page.locator('nav').getByText('成员管理').click()
  await button('归属与管辖').click()
  await button(/小周/).click()
  await button('编辑范围').click()
  await submit('预览授权影响')
  await page.getByText('冲突前原输入',{exact:false}).waitFor()
  assert.equal(await button('确认提交').count(),0)
  assert.equal(previews.length,3)
  assert.deepEqual(grantWrites,['4'])
  await button('编辑范围').click()
  await submit('预览授权影响')
  await page.getByText('角色授权已更新').waitFor()
  await button('编辑范围').waitFor()
  assert.deepEqual(grantWrites,['4','5'])
  const before=previews.length
  await button('新增授权').click()
  await page.getByLabel('分配角色').selectOption(target.id)
  await submit('预览授权影响')
  await page.getByText(/请求编号 grant-create/).waitFor()
  assert.equal(grantCreates.length,1)
  assert.ok(await button('预览授权影响').isDisabled())
  await button(/按原请求重试/).click()
  await button('编辑范围').waitFor()
  verifyRetry(grantCreates,'3')
  assert.equal(previews.length,before+1)
  assert.deepEqual(JSON.parse(grantCreates[0].body),previews[before].change)
  assert.deepEqual(errors,[])
  assert.deepEqual(unexpected,[])
  await context.close()
}
