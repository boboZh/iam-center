// 单独编译，所有请求由本页拦截。常规 dist 及实际 BFF 均不启用 M1 工作区。
const assert = require('node:assert/strict')
const path = require('node:path')
const { randomUUID: uuid } = require('node:crypto')

async function assets() {
  const { build } = await import('vite')
  const result = await build({root:path.resolve(__dirname,'..'), mode:'org-fixture',
    logLevel:'error', build:{write:false}})
  return new Map(result.output.map(item => ['/'+item.fileName,item.code ?? item.source]))
}

// 在浏览器已读完响应、应用尚未接收时暂停。即使取消网络请求也会交回旧数据。
async function holdResponse(page, suffix, action) {
  await page.evaluate(suffix => {
    const original = Response.prototype.json
    Response.prototype.json = async function() {
      if (!new URL(this.url).pathname.endsWith(suffix)) return original.call(this)
      Response.prototype.json = original
      const data = await original.call(this)
      await new Promise(resolve => { window.releaseResponse = resolve })
      return data
    }
  }, suffix)
  await action()
  await page.waitForFunction(() => !!window.releaseResponse)
  return () => page.evaluate(async () => {
    window.releaseResponse()
    delete window.releaseResponse
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))
  })
}

const refreshCases = ['预览后禁用','切换后迟到详情','重载期间恢复又禁用','完整名单移除',
  '移除后迟到预览','移除后迟到名单','筛选、分页与失败']
async function testRefresh(browser,files) {
  const failures = []
  for (const scenario of refreshCases) {
    try { await exercise(browser,files,scenario) }
    catch (e) { failures.push(new Error(scenario,{cause:e})) }
  }
  if (failures.length) throw new AggregateError(failures,'成员名单刷新回归失败')
}
module.exports = async browser => {
  const files = await assets()
  await testRefresh(browser,files)
  await exercise(browser,files)
}

if (require.main === module) {
  const { chromium } = require('playwright')
  chromium.launch({channel:'chrome'}).then(async browser => {
    try { await testRefresh(browser,await assets()) }
    finally { await browser.close() }
  }).catch(e=>{ console.error(e); process.exitCode=1 })
}

async function exercise(browser,files,scenario) {
  const page = await browser.newPage()
  page.setDefaultTimeout(4500)
  const origin = 'https://org.iam.test'
  const tenant = uuid()
  const root = '/api/v2/tenants/'+tenant+'/'
  const hq = uuid(), region = uuid(), store = uuid(), second = uuid(), inactive = uuid()
  const member = uuid(), paused = uuid()
  const nodes = new Map()
  const create = (id,data) => nodes.set(id,{id,revision:1,status:'ACTIVE',effective_status:'ACTIVE',...data})
  create(hq,{kind:'HQ',name:'总部'})
  const people = [{membership_id:member,display_name:'小林',status:'ACTIVE',phone_masked:'138****0012'},
    {membership_id:paused,display_name:'小周',status:'DISABLED'}]
  let policy = 1
  let links = {belong_node_ids:[store,inactive],manage_node_ids:[region]}
  let disableOnWrite = false, missing = true, drift = false, conflict = false, unknown = false, changed = false
  let delayed, cursor = false
  let listFailure = false, paginate = false
  let limitBatch = false, protectWrite = false
  const recoveryWrites = [], recoveryReads = []
  const recoveredId = uuid()
  const writes = [], previews = [], batches = [], errors = [], filters = []
  page.on('pageerror',e=>errors.push(e.message))
  function detail(n) {
    const ancestor_path = []
    for (let p=nodes.get(n.parent_id);p;p=nodes.get(p.parent_id)) {
      ancestor_path.unshift({id:p.id,kind:p.kind,name:p.name})
    }
    return {...n,ancestor_path}
  }
  await page.route('**/*',async route => {
    const req = route.request()
    const {origin:host,pathname,searchParams:q} = new URL(req.url())
    const method = req.method(), headers = req.headers()
    const reply = (json,status=200) => route.fulfill({json,status,headers:{'X-Policy-Revision':String(policy)}})
    try {
      assert.equal(host,origin)
      if (pathname==='/bff/admin/session') return route.fulfill({headers:{'X-CSRF-Token':'mock'},
        json:{authenticated:true,entry:'tenant',role:'TENANT_ADMIN',tenant_id:tenant,
          tenant_name:'测试企业',display_name:'专管',context_version:'17'}})
      if (pathname.startsWith('/bff/admin/api/admin/')) return reply({items:[],page:1,size:20,total:0})
      if (!pathname.startsWith(root)) {
        if (req.isNavigationRequest()) return route.fulfill({body:files.get('/index.html'),contentType:'text/html'})
        if (!files.has(pathname)) return route.fulfill({status:204})
        return route.fulfill({body:files.get(pathname),contentType:pathname.endsWith('.js')?'text/javascript':'text/css'})
      }
      assert.equal(headers['x-context-version'],'17')
      if (method!=='GET') assert.equal(headers['x-csrf-token'],'mock')
      const key = pathname.slice(root.length)
      const id = key.split('/')[1]
      const body = req.postDataJSON()
      if (key==='nodes/batch' && limitBatch) {
        limitBatch=false
        return reply({code:'RATE_LIMITED',retry_after:1},429)
      }
      if (method==='GET') recoveryReads.push({key,params:Object.fromEntries(q)})
      if (method==='PATCH' && protectWrite) {
        protectWrite=false
        return route.fulfill({status:503,headers:{'Retry-After':'1'},json:{code:'AUTH_STATE_UNAVAILABLE'}})
      }
      if (method==='POST' && key==='nodes' && body.name==='回执待核') {
        recoveryWrites.push({key:headers['idempotency-key'],body})
        if (recoveryWrites.length===1) {
          create(recoveredId,body)
          policy++
          return reply({code:'INTERNAL_ERROR',request_id:'unknown-create'},500)
        }
        assert.deepEqual(recoveryWrites[0],recoveryWrites.at(-1))
        return reply({resource_id:recoveredId,revision:1})
      }
      if (changed) return reply({code:'ROLE_CONTEXT_CHANGED'},409)
      if (key==='nodes' && method==='GET') {
        const query = q.get('query'), kind = q.get('kind'), status = q.get('status')
        if (query==='迟到' || query==='X02') { delayed=route; return }
        if (q.has('cursor')) {
          cursor=false
          return reply({code:'CURSOR_STALE'},409)
        }
        const items = [...nodes.values()].filter(n=>
          (q.has('parent_id') ? n.parent_id===q.get('parent_id') : query || kind || status || !n.parent_id) &&
          (!query || n.name.includes(query) || n.store_code?.includes(query)) &&
          (!kind || n.kind===kind) && (!status || n.status===status))
        return reply({items:items.map(detail),org_authz_version:1,next_cursor:cursor?'expired':undefined})
      }
      if (key==='nodes/batch') {
        batches.push(body.node_ids)
        assert.ok(body.node_ids.length<=200 && body.node_ids.length>0)
        return reply({items:body.node_ids.filter(i=>!missing || i!==inactive).map(i=>detail(nodes.get(i))),org_authz_version:1})
      }
      if (key.startsWith('nodes/') && method==='GET') return reply(detail(nodes.get(id)))
      if (key==='members') {
        filters.push(Object.fromEntries(q))
        if (listFailure) return route.abort()
        if (paginate) return reply(q.has('cursor') ? {items:[people[0]]} : {items:[people[1]],next_cursor:'more'})
        return reply({items:people.filter(p=>!q.has('status') || p.status===q.get('status'))})
      }
      if (key.endsWith('/access')) {
        const p = people.find(p=>p.membership_id===id)
        return reply({membership_id:id,status:p.status,display_name:p.display_name,
          affiliations:links,grants:[],policy_revision:policy})
      }
      if (key==='preview') {
        previews.push(body)
        if (drift) { drift=false; policy++ }
        return reply({affected_members:1,affected_stores:2,requires_relogin:true,policy_revision:policy,
          affected_samples:[{membership_id:member,display_name:'小林',role_ids:[]}]})
      }
      writes.push({key,body,headers,method})
      if (disableOnWrite) {
        disableOnWrite=false
        people[0].status='DISABLED'
        return reply({code:'VERSION_CONFLICT'},409)
      }
      if (conflict) {
        conflict=false
        nodes.get(id).name='最新门店'
        nodes.get(id).revision++
        return reply({code:'VERSION_CONFLICT'},409)
      }
      if (unknown) { unknown=false; return reply({code:'INTERNAL_ERROR',request_id:'local-500'},500) }
      if (key==='nodes') {
        assert.equal(method,'POST')
        create(store,body)
        policy++
        return reply({resource_id:store,revision:1})
      }
      if (key.endsWith('/affiliations')) {
        assert.equal(method,'PUT')
        assert.equal(id,member)
        assert.deepEqual(body,previews.at(-1).change)
        assert.equal(headers['x-policy-revision'],String(policy))
        links=body
        return reply({resource_id:id,revision:++policy})
      }
      assert.equal(method,'PATCH')
      const n=nodes.get(id)
      assert.equal(headers['x-expected-revision'],String(n.revision))
      if (body.parent_id || body.status) {
        assert.equal(headers['x-policy-revision'],String(policy))
        assert.deepEqual(body,previews.at(-1).change)
        policy++
      } else assert.equal(headers['x-policy-revision'],undefined)
      Object.assign(n,body)
      n.effective_status=n.status
      return reply({resource_id:id,revision:++n.revision})
    } catch (e) {
      errors.push(e.message)
      await route.abort()
    }
  })

  const button = name => page.getByRole('button',{name,exact:true})
  const click = name => button(name).click()
  const input = text => page.getByLabel(text,{exact:true})
  const visible = text => page.getByText(text,{exact:true}).first().waitFor()
  const pick = (text,scope=page) => scope.locator('.org-item').filter({hasText:text}).first().click()
  const right = page.locator('.org-layout > :last-child')
  const saved = () => right.getByRole('button',{name:'编辑资料'}).waitFor()
  async function checkRefresh() {
    create(inactive,{kind:'DEPARTMENT',name:'研发部',parent_id:hq})
    links={belong_node_ids:[inactive],manage_node_ids:[]}
    const person=people[0]
    missing=scenario==='重载期间恢复又禁用'
    if (missing) person.status='DISABLED'
    await page.goto(origin+'/tenant/members')
    await click('归属与管辖')
    const list=page.locator('.org-layout > :first-child')
    const row=list.locator('.org-item').filter({hasText:'小林'})
    const readonly='成员已禁用，仅可查看现有关系。'
    async function disable() {
      person.status='DISABLED'
      await click('刷新名单')
      await row.filter({hasText:'已禁用'}).waitFor()
    }
    async function remove() {
      people.shift()
      await click('刷新名单')
      await list.getByText('小周',{exact:true}).waitFor()
      await list.getByRole('status').waitFor({state:'hidden'})
      assert.equal(await row.count(),0)
    }
    async function previewWithReference(refreshDuringRead=false) {
      await click('移除所属节点研发部')
      drift=true
      if (refreshDuringRead) {
        const release=await holdResponse(page,'/nodes/batch',()=>click('预览影响'))
        await click('刷新名单')
        await row.waitFor()
        await release()
      } else await click('预览影响')
      await button('清除参考').waitFor()
      await click('移除所属节点研发部')
      await click('预览影响')
      await button('确认提交').waitFor()
    }

    if (scenario!=='切换后迟到详情') await pick('小林')
    switch (scenario) {
      case '预览后禁用':
        await previewWithReference()
        await disable()
        break
      case '切换后迟到详情': {
        await pick('小周')
        await visible(readonly)
        const release=await holdResponse(page,'/access',()=>pick('小林'))
        await disable()
        await release()
        break
      }
      case '重载期间恢复又禁用': {
        await visible(readonly)
        missing=false
        person.status='ACTIVE'
        const release=await holdResponse(page,'/nodes/batch',()=>click('重新加载'))
        await disable()
        await release()
        break
      }
      case '完整名单移除':
        await previewWithReference()
        await remove()
        break
      case '移除后迟到预览': {
        const release=await holdResponse(page,'/preview',()=>click('预览影响'))
        await remove()
        await release()
        break
      }
      case '移除后迟到名单': {
        await previewWithReference()
        const release=await holdResponse(page,'/members',()=>click('刷新名单'))
        assert.ok(await button('确认提交').isVisible())
        await remove()
        await release()
        assert.equal(await row.count(),0)
        break
      }
      case '筛选、分页与失败':
        await previewWithReference(true)
        await input('成员状态').selectOption('DISABLED')
        await list.getByText('小周',{exact:true}).waitFor()
        assert.equal(await row.count(),0)
        assert.ok(await button('清除参考').isVisible())
        paginate=true
        await input('成员状态').selectOption('')
        await button('加载更多').waitFor()
        assert.ok(await button('确认提交').isVisible())
        await click('加载更多')
        await row.waitFor()
        paginate=false
        listFailure=true
        await click('刷新名单')
        await list.getByRole('alert').waitFor()
        assert.ok(await button('确认提交').isVisible())
        assert.ok(await button('清除参考').isVisible())
        listFailure=false
        await disable()
        break
      default: assert.fail(scenario)
    }

    if (!people.includes(person)) {
      assert.equal(await button('关闭详情').count(),0,scenario)
      assert.equal(await list.locator('.chosen').count(),0)
      assert.doesNotMatch(await right.innerText(),/小林|研发部/)
      await visible('该成员已不在当前名单中，原输入已清除。')
    } else {
      await right.getByText('小林',{exact:true}).waitFor()
      await visible(readonly)
      await pick('小林')
      await visible(readonly)
      assert.ok((await right.innerText()).includes('研发部'))
    }
    for (const name of ['确认提交','预览影响','清除参考','添加所属节点','移除所属节点研发部']) {
      assert.equal(await button(name).count(),0,scenario+' 残留 '+name)
    }
    if (scenario==='预览后禁用') {
      person.status='ACTIVE'
      await click('刷新名单')
      await button('移除所属节点研发部').waitFor()
      await button('预览影响').waitFor()
      assert.equal(await button('清除参考').count(),0)
      assert.equal(await button('确认提交').count(),0)
    }
    assert.deepEqual(writes,[])
    assert.deepEqual(errors,[])
    console.log('PASS 成员名单刷新 · '+scenario)
  }

  try {
    if (scenario) return await checkRefresh()
    await page.goto(origin+'/tenant/org')
    await click('展开总部')
    await visible('暂无下级节点')
    await pick('总部')
    await click('新建门店')
    await input('名称').fill('同名店')
    await input('门店编码').fill('A01')
    await click('确认创建')
    assert.equal(writes.length,0)
    await input('经营阶段').selectOption('PREPARING')
    await click('确认创建')
    await saved()
    assert.match(writes[0].headers['idempotency-key'],/^[a-f0-9-]{36}$/)
    assert.equal(writes[0].body.parent_id,hq)
    assert.equal(writes[0].body.lifecycle_stage,'PREPARING')
    await visible('筹备期')
    await click('编辑资料')
    await input('经营阶段').selectOption('RAMP_UP')
    await input('地址').fill('西街')
    await input('预计开业日期').fill('2027-02-01')
    await input('实际开业日期').fill('2027-01-02')
    await click('保存资料')
    await visible('西街')
    await visible('2027-02-01')
    await visible('2027-01-02')
    await visible('爬坡期')
    await click('编辑资料')
    for (const field of ['预计开业日期','实际开业日期','地址']) await input(field).fill('')
    await click('保存资料')
    await saved()
    for (const key of ['planned_opening_date','actual_opening_date','address']) assert.equal(writes.at(-1).body[key],null)
    console.log('PASS 空树建首店、必选阶段、地址和两日期补录与清空、对象版本')

    create(region,{kind:'REGION',name:'东区',parent_id:hq})
    create(second,{...nodes.get(store),id:second,store_code:'B02',parent_id:region})
    create(inactive,{kind:'DEPARTMENT',name:'旧部门',status:'DISABLED',effective_status:'DISABLED',parent_id:hq})
    const search=input('搜索节点').first()
    cursor=true
    await search.fill('同名店')
    await click('加载更多')
    await page.locator('.org-item').filter({hasText:'B02'}).waitFor()
    await page.locator('.org-item').filter({hasText:'A01'}).waitFor()
    const started=page.waitForRequest(r=>new URL(r.url()).searchParams.get('query')==='迟到')
    await search.fill('迟到')
    await started
    await search.fill('B02')
    await pick('B02')
    await delayed.fulfill({json:{items:[nodes.get(store)]},headers:{'X-Policy-Revision':String(policy)}})
    await right.getByText('同名店 · B02',{exact:true}).waitFor()
    assert.equal(await page.locator('.org-item').filter({hasText:'A01'}).count(),0)
    await search.fill('A01')
    await pick('A01')
    await click('调区')
    await right.getByLabel('搜索节点').fill('东区')
    await pick('东区',right)
    await click('预览影响')
    await visible('影响 1 人 · 2 家门店')
    await visible('人员抽样 · 小林')
    assert.deepEqual(previews.at(-1),{kind:'NODE',id:store,change:{parent_id:region}})
    await click('确认提交')
    await saved()
    assert.deepEqual(writes.at(-1).body,{parent_id:region})
    await click('启停与归档')
    await input('变更状态').selectOption('DISABLED')
    await click('预览影响')
    await click('返回修改')
    await click('取消')
    assert.equal(writes.length,4)
    await click('编辑资料')
    await input('名称').fill('我的草稿')
    conflict=true
    await click('保存资料')
    await visible('名称 · 我的草稿')
    assert.equal(await input('名称').inputValue(),'最新门店')
    assert.equal(writes.length,5)
    await click('清除参考')
    await input('地址').fill('未知写入')
    unknown=true
    await click('保存资料')
    await page.getByRole('alert').filter({hasText:'local-500'}).waitFor()
    await saved()
    assert.equal(writes.length,6)
    console.log('PASS 重名显码、分支搜索、游标重查、迟到隔离、调区预览、冲突只读比对与未知结果回读')

    // 冲突重读成功后，另一位管理员归档当前节点。重新搜索时即应销毁参考和确认。
    const retiring=uuid()
    create(retiring,{...nodes.get(store),id:retiring,name:'待归档',store_code:'X01'})
    await search.fill('待归档')
    await pick('X01')
    await right.getByText('待归档 · X01',{exact:true}).waitFor()
    await click('启停与归档')
    await input('变更状态').selectOption('DISABLED')
    drift=true
    await click('预览影响')
    await visible('变更为停用')
    await input('变更状态').selectOption('DISABLED')
    await click('预览影响')
    await button('确认提交').waitFor()
    assert.ok(await button('清除参考').isVisible())
    Object.assign(nodes.get(retiring),{status:'ARCHIVED',effective_status:'ARCHIVED'})
    nodes.get(retiring).revision++
    policy++
    await search.fill('X01')
    await page.locator('.org-item').filter({hasText:'X01'}).filter({hasText:'归档'}).waitFor()
    assert.equal(await button('确认提交').count(),0)
    assert.equal(await button('清除参考').count(),0)
    assert.equal(await input('变更状态').count(),0)
    await pick('X01')
    await visible('已归档，仅可查看')
    assert.equal(await button('编辑资料').count(),0)
    assert.equal(writes.length,6)
    console.log('PASS 搜索确认当前节点归档后清空旧表单、预览与冲突参考，重选只读')

    // 仅从调区选择器获知源节点已归档。先发出的预览即使随后到达也不能重新确认。
    const moving=uuid()
    create(moving,{...nodes.get(store),id:moving,parent_id:hq,name:'调区源店',store_code:'X02'})
    await search.fill('调区源店')
    await pick('X02')
    await right.getByText('调区源店 · X02',{exact:true}).waitFor()
    await click('调区')
    const destination=right.getByLabel('搜索节点')
    await destination.fill('东区')
    await pick('东区',right)
    drift=true
    await click('预览影响')
    await button('清除参考').waitFor()
    await destination.fill('东区')
    await pick('东区',right)
    const sourceQuery=page.waitForRequest(r=>new URL(r.url()).searchParams.get('query')==='X02')
    await destination.fill('X02')
    await sourceQuery
    const releasePreview=await holdResponse(page,'/preview',()=>click('预览影响'))
    Object.assign(nodes.get(moving),{status:'ARCHIVED',effective_status:'ARCHIVED'})
    nodes.get(moving).revision++
    policy++
    await delayed.fulfill({json:{items:[detail(nodes.get(moving))],org_authz_version:1},
      headers:{'X-Policy-Revision':String(policy)}})
    await visible('节点已归档，原输入已清除。')
    await releasePreview()
    assert.equal(await destination.count(),0)
    assert.equal(await button('清除参考').count(),0)
    assert.equal(await button('确认提交').count(),0)
    assert.equal(writes.length,6)
    console.log('PASS 调区选择器确认源节点归档后销毁冲突参考并丢弃迟到预览')

    await search.fill('B02')
    await pick('B02')
    await right.getByText('同名店 · B02',{exact:true}).waitFor()
    assert.equal(await button('新建门店').count(),0)
    for (const status of ['DISABLED','ACTIVE','ARCHIVED']) {
      await click('启停与归档')
      await input('变更状态').selectOption(status)
      await click('预览影响')
      await click('确认提交')
      if (status==='ARCHIVED') await visible('已归档，仅可查看')
      else await saved()
      assert.deepEqual(writes.at(-1).body,{status})
    }
    assert.equal(await button('编辑资料').count(),0)
    await search.fill('总部')
    await pick('总部')
    await click('新建下级组织')
    assert.equal(await input('经营阶段').count(),0)
    assert.equal(await input('地址').count(),0)
    await click('取消')
    assert.equal(await button('启停与归档').count(),0)
    // 用独立未归档店作为后续成员用例的候选。
    const candidate=uuid()
    create(candidate,{...nodes.get(second),id:candidate,store_code:'B03',status:'ACTIVE',effective_status:'ACTIVE'})
    console.log('PASS 启停、归档终态、门店叶节点、总部禁停、非门店无经营资料')
    await page.getByRole('link',{name:'成员管理'}).click()
    await click('归属与管辖')
    await input('成员状态').selectOption('DISABLED')
    await pick('小周')
    await visible('成员已禁用，仅可查看现有关系。')
    assert.equal(await button('预览影响').count(),0)
    await input('成员状态').selectOption('')
    await click('按节点筛选')
    await input('搜索节点').fill('东区')
    await pick('东区')
    await input('搜索成员').fill('小林')
    await pick('小林')
    await right.getByText('小林',{exact:true}).waitFor()
    assert.deepEqual(filters.at(-1),{query:'小林',node_id:region})
    await right.getByText(/1 项关联节点未能完整回显/).waitFor()
    assert.equal((await right.innerText()).includes(inactive),false)
    assert.equal(await button('预览影响').count(),0)
    assert.equal(await button('添加所属节点').count(),0)
    missing=false
    await click('重新加载')
    await visible('停用 · 可保留或移除')
    await click('添加管辖节点')
    await input('搜索节点').fill('旧部门')
    const disabled=right.locator('.org-item').filter({hasText:'旧部门'})
    await disabled.waitFor()
    assert.ok(await disabled.isDisabled())
    await input('搜索节点').fill('B03')
    await pick('B03',right)
    drift=true
    await click('预览影响')
    await visible('冲突前原输入，仅供人工比对，未自动应用')
    assert.equal(await button('确认提交').count(),0)
    assert.equal(await button('移除管辖节点同名店 · B03').count(),0)
    await pick('小周')
    await visible('成员已禁用，仅可查看现有关系。')
    await pick('小林')
    await button('移除所属节点旧部门').waitFor()
    assert.equal(await button('清除参考').count(),0)
    await click('移除所属节点旧部门')
    for (const group of ['所属节点','管辖节点']) {
      await click('添加'+group)
      await input('搜索节点').fill('B03')
      await pick('B03',right)
      await click('收起选择')
    }
    await click('预览影响')
    await visible('受影响的成员需重新登录')
    assert.deepEqual(previews.at(-1),{kind:'AFFILIATIONS',id:member,
      change:{belong_node_ids:[store,candidate],manage_node_ids:[region,candidate]}})
    await click('确认提交')
    await visible('归属与管辖已保存')
    assert.equal(writes.length,10)
    assert.deepEqual(writes.at(-1).body,links)
    console.log('PASS 成员筛选、禁用只读、缺项冻结与重载、失效节点、预览漂移和双集合原子替换')

    await pick('小林')
    await click('移除管辖节点同名店 · B03')
    await click('预览影响')
    disableOnWrite=true
    await click('确认提交')
    await visible('目标已失效或只读，原输入已清除。')
    assert.equal(await button('清除参考').count(),0)
    people[0].status='ACTIVE'
    await click('刷新名单')
    console.log('PASS 成员 A→B→A 表单隔离、提交冲突且目标禁用时关闭并销毁原输入')

    limitBatch=true
    await pick('小林')
    await right.getByRole('alert').filter({hasText:'1 秒后再试'}).waitFor()
    assert.ok(await button('重新加载').isDisabled())
    await click('重新加载')
    await button('预览影响').waitFor()
    await click('关闭详情')
    console.log('PASS 批量 429 等待后完整重载')

    await page.getByRole('link',{name:'组织与门店'}).click()
    for (const code of ['A 01','A  01']) {
      const id=uuid()
      create(id,{...nodes.get(store),id,name:'空格店',store_code:code})
    }
    await input('搜索节点').fill('空格店')
    const twins=page.locator('.org-item').filter({hasText:'空格店'})
    await twins.nth(1).waitFor()
    assert.deepEqual((await twins.allInnerTexts()).map(t=>t.split('\n')[0]),['空格店 · A 01','空格店 · A  01'])
    await input('搜索节点').fill('东区')
    await pick('东区')
    await click('编辑资料')
    await input('名称').fill('暂不写入')
    protectWrite=true
    const readsBefore=recoveryReads.length
    await click('保存资料')
    await right.getByRole('alert').filter({hasText:'1 秒后再试'}).waitFor()
    assert.ok(await button('保存资料').isDisabled())
    await click('取消')
    assert.equal(recoveryReads.length,readsBefore)
    await click('新建下级组织')
    await input('名称').fill('回执待核')
    await click('确认创建')
    await right.getByRole('alert').filter({hasText:'unknown-create'}).waitFor()
    await right.locator('.org-note .org-code').filter({hasText:'回执待核'}).waitFor()
    assert.equal(recoveryWrites.length,1)
    assert.match(recoveryWrites[0].key,/^[a-f0-9-]{36}$/)
    assert.deepEqual(recoveryReads.at(-1).params,{parent_id:region,kind:'REGION',query:'回执待核'})
    const beforeRetry=recoveryReads.length
    await click('已核实，按原请求重试')
    await saved()
    assert.equal(recoveryWrites.length,2)
    assert.deepEqual(recoveryWrites[1],recoveryWrites[0])
    assert.ok(recoveryReads.slice(beforeRetry).some(r=>r.key==='nodes/'+recoveredId))
    console.log('PASS 合法连续空格店码、503 暂停依赖请求、创建未知回查原分支与手动原键核实')
    await page.getByRole('link',{name:'成员管理'}).click()
    await click('归属与管辖')
    const ids = Array.from({length:201},()=>uuid())
    ids.forEach((id,i)=>create(id,{name:'分部'+i,kind:'DEPARTMENT',parent_id:hq}))
    links={belong_node_ids:ids.slice(0,200),manage_node_ids:[ids[0],ids[200]]}
    await pick('小林')
    await button('移除管辖节点分部200').waitFor()
    assert.deepEqual(batches.slice(-2).map(a=>a.length),[200,1])
    assert.ok(await button('添加所属节点').isDisabled())
    changed=true
    await click('预览影响')
    await page.getByRole('alert').filter({hasText:'工作区已变化'}).waitFor()
    assert.equal(await button('确认提交').count(),0)
    assert.equal(writes.length,11)
    assert.deepEqual(errors,[])
    console.log('PASS 批量回显去重分批、上限、工作区失效清理且不重放')
  } catch (e) {
    console.error(errors, (await page.locator('body').innerText()).slice(0,600))
    throw e
  } finally { await page.close() }
}
