<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api, explain, Failure, user, type AdminMembership, type AdminRoster, type Page,
  type ProductAdmin, type SubscribedProduct } from './api'
import Icon from './Icon.vue'

type Person = Pick<AdminMembership, 'membership_id' | 'display_name'>
const tenant = 'tenants/' + user.value!.tenant_id
const path = tenant + '/subscribed-products'
const products = ref<SubscribedProduct[]>()
const error = ref('')
const notice = ref('')
const loading = ref(false)
const dialog = ref<HTMLDialogElement>()
const product = ref<SubscribedProduct>()
const roster = ref<AdminRoster>()
const selected = ref(new Map<string, Person>())
const phones = ref(new Map<string, string | null>())
const rosterChanges = ref<{ added: Person[]; removed: Person[] }>()
const message = ref('')
const saving = ref(false)
const keyword = ref('')
const page = ref<Page<AdminMembership>>()
const candidateError = ref('')
let filter = ''
let generation = 0
let searchId = 0
let saveId = 0
let timer: number | undefined

const current = computed(() => new Map(roster.value?.items.map(row => [row.membership_id, row])))
const additions = computed(() => [...selected.value.values()].filter(row => !current.value.has(row.membership_id)))
const removals = computed(() => [...current.value.values()].filter(row => !selected.value.has(row.membership_id)))
const candidates = computed(() => page.value?.items.filter(row => row.admin_candidate && !current.value.has(row.membership_id)))
const matches = computed(() => {
  if (!page.value || !filter) return []
  const ids = new Set(page.value.items.map(row => row.membership_id))
  return roster.value?.items.filter(row => ids.has(row.membership_id)) ?? []
})
const changed = computed(() => additions.value.length + removals.value.length > 0)
function paused(row: ProductAdmin) {
  return row.account_status !== 'ACTIVE' || row.membership_status !== 'ACTIVE'
}
// 名单不含手机号。用关系 ID 区分未搜到或掩码相同的成员，短号重复时显示完整 ID。
const suffixCounts = computed(() => {
  const ids = new Set([...current.value.keys(), ...selected.value.keys(), ...phones.value.keys()])
  for (const row of rosterChanges.value?.removed ?? []) ids.add(row.membership_id)
  const suffixes = new Map<string, number>()
  for (const id of ids) {
    const suffix = id.slice(-8)
    suffixes.set(suffix, (suffixes.get(suffix) ?? 0) + 1)
  }
  return suffixes
})
function identity(row: Person) {
  const id = row.membership_id
  const suffix = id.slice(-8)
  const marker = suffixCounts.value.get(suffix) === 1 ? suffix : id
  return [phones.value.get(id), '#' + marker].filter(Boolean).join(' · ')
}
function personLabel(row: Person) { return row.display_name + '（' + identity(row) + '）' }
function names(rows: Person[]) { return rows.map(personLabel).join('、') || '无' }

function close() {
  generation++
  searchId++
  saveId++
  dialog.value?.close()
  product.value = undefined
  roster.value = undefined
  page.value = undefined
  selected.value.clear()
  phones.value.clear()
  rosterChanges.value = undefined
  keyword.value = filter = candidateError.value = message.value = error.value = ''
  loading.value = saving.value = false
}

function expire(id: string) {
  products.value = products.value?.filter(p => p.product_id !== id)
  if (product.value?.product_id === id) {
    close()
    notice.value = '产品订阅已失效，已关闭管理员名单。'
  }
}

// 到期先撤下入口，即使随后的刷新失败也不能继续编辑。长订阅分段等待。
function schedule() {
  window.clearTimeout(timer)
  const ends = products.value?.flatMap(p => p.expires_at === null ? [] : [p.expires_at * 1000]) ?? []
  if (!ends.length) return
  timer = window.setTimeout(() => {
    for (const p of products.value ?? []) {
      if (p.expires_at !== null && p.expires_at * 1000 <= Date.now()) expire(p.product_id)
    }
    schedule()
    if (!saving.value) void refresh()
  }, Math.min(2147483647, Math.max(0, Math.min(...ends) - Date.now())))
}

function setRoster(next: AdminRoster) {
  if (next.product_id !== product.value?.product_id || !Array.isArray(next.items)
    || !Number.isSafeInteger(next.roster_version) || next.roster_version < 1) throw new Error()
  const previous = roster.value
  const draft = new Map<string, Person>(next.items.map(row => [row.membership_id, row]))
  if (previous) {
    // 只重放本地勾选差异，保留其他编辑者新增的成员。版本改变后必须人工再次提交。
    const added = next.items.filter(row => !current.value.has(row.membership_id))
    const removed = previous.items.filter(row => !draft.has(row.membership_id))
    for (const row of additions.value) draft.set(row.membership_id, row)
    for (const row of removals.value) draft.delete(row.membership_id)
    if (next.roster_version !== previous.roster_version) {
      message.value = ''
      rosterChanges.value = { added, removed }
    }
  }
  roster.value = next
  selected.value = draft
}

async function refresh() {
  const id = ++generation
  const active = product.value
  const previous = roster.value?.roster_version
  error.value = ''
  loading.value = true
  try {
    const data = await api<{items: SubscribedProduct[]}>(path)
    if (generation !== id) return false
    products.value = data.items.filter(row => row.expires_at === null || row.expires_at * 1000 > Date.now())
    schedule()
    if (!active) return true
    const latest = products.value.find(row => row.product_id === active.product_id)
    if (!latest) {
      expire(active.product_id)
      return false
    }
    product.value = latest
    const result = await api<AdminRoster>(path + '/' + active.product_id + '/admins')
    if (generation !== id) return false
    setRoster(result)
    latest.admin_count = result.items.length
    return previous === result.roster_version
  } catch (failure) {
    if (generation !== id) return false
    if (active && failure instanceof Failure && failure.code === 'PRODUCT_NOT_SUBSCRIBED') expire(active.product_id)
    else error.value = '读取失败。' + explain(failure)
    return false
  } finally {
    if (generation === id) loading.value = false
  }
}

async function search(number = 1) {
  const id = ++searchId
  if (number === 1) filter = keyword.value.trim()
  page.value = undefined
  candidateError.value = ''
  const query = new URLSearchParams({ page:String(number), size:'20' })
  if (filter) query.set('keyword', filter)
  try {
    const result = await api<Page<AdminMembership>>(tenant + '/members?' + query)
    if (id !== searchId) return
    for (const row of result.items) phones.value.set(row.membership_id, row.phone_masked)
    page.value = result
  } catch (failure) {
    if (id === searchId) candidateError.value = explain(failure)
  }
}

function open(row: SubscribedProduct) {
  product.value = row
  notice.value = ''
  dialog.value?.showModal()
  void refresh()
  void search()
}

function toggle(row: Person) {
  if (!selected.value.delete(row.membership_id)) selected.value.set(row.membership_id, row)
}

async function save() {
  if (saving.value || loading.value || error.value || !changed.value) return
  // 核对、提交、回读会分别推进 generation，但只能由本次保存解除锁定。
  const owner = ++saveId
  saving.value = true
  message.value = ''
  rosterChanges.value = undefined
  try {
    const ready = await refresh()
    if (owner !== saveId || !ready || !roster.value || !product.value) return
    await submit(owner, product.value, roster.value.roster_version)
  } finally {
    if (owner === saveId) saving.value = false
  }
}

async function submit(owner: number, active: SubscribedProduct, version: number) {
  const id = generation
  const target = [...selected.value.keys()]
  try {
    const result = await api<AdminRoster>(path + '/' + active.product_id + '/admins', 'PUT', {
      roster_version: version, membership_ids: target,
    })
    if (owner !== saveId || generation !== id) return
    setRoster(result)
    close()
    notice.value = active.product_name + '的管理员名单已保存。'
    await refresh()
  } catch (failure) {
    if (owner !== saveId || generation !== id) return
    if (failure instanceof Failure && failure.code === 'PRODUCT_NOT_SUBSCRIBED') {
      expire(active.product_id)
      return
    }
    const conflict = failure instanceof Failure && failure.status === 409
    const unknown = !(failure instanceof Failure) || failure.status >= 500
    if (conflict || unknown) {
      // 写入结果未知只回读。读失败时保留草稿并禁用提交，直到明确读到名单。
      await refresh()
      if (owner !== saveId || !product.value) return
      if (unknown) {
        message.value = error.value ? '未能确认保存结果，请重试读取名单。'
          : target.length === current.value.size && target.every(key => current.value.has(key)) ? '已回读名单，当前结果与提交一致。' : '保存结果未确认，请核对当前名单与待保存变更。'
      } else {
        if (!rosterChanges.value) message.value = '名单或成员状态已变化，请核对人选后再保存。'
        void search()
      }
    } else message.value = explain(failure)
  }
}

function returnToPage() {
  if (document.visibilityState === 'visible' && !saving.value) {
    void refresh()
    if (product.value) void search(page.value?.page)
  }
}
onMounted(() => {
  void refresh()
  document.addEventListener('visibilitychange', returnToPage)
  window.addEventListener('focus', returnToPage)
})
onUnmounted(() => {
  generation++
  searchId++
  saveId++
  window.clearTimeout(timer)
  document.removeEventListener('visibilitychange', returnToPage)
  window.removeEventListener('focus', returnToPage)
})
</script>

<template>
  <section class="panel">
    <div class="bar">
      <h2>生效中的产品 <small v-if="products">共 {{ products.length }} 项</small></h2>
      <button :disabled="loading" @click="refresh"><Icon name="refresh-cw"/>刷新</button>
    </div>
    <p v-if="notice" role="status">{{ notice }}</p>
    <p v-if="error && !product" role="alert">{{ error }} <button @click="refresh">重试</button></p>
    <p v-else-if="!products" role="status">正在读取产品…</p>
    <p v-else-if="!products.length" class="empty">当前企业暂无生效中的产品</p>
    <div v-else class="scroll">
      <table><thead><tr><th>产品</th><th>有效期至</th><th>管理员</th><th>操作</th></tr></thead>
        <tbody><tr v-for="row in products" :key="row.product_id">
          <td>{{ row.product_name }}<small>{{ row.product_code }}</small></td>
          <td>{{ row.expires_at === null ? '长期有效' : new Date(row.expires_at * 1000).toLocaleString() }}</td>
          <td>{{ row.admin_count }} 人</td>
          <td><button :disabled="loading" @click="open(row)">{{ row.admin_count ? '管理产品管理员' : '指定产品管理员' }}</button></td>
        </tr></tbody>
      </table>
    </div>
  </section>
  <dialog ref="dialog" aria-labelledby="roster-title" @cancel.prevent="!saving && close()">
    <div class="bar"><h2 id="roster-title">{{ product?.product_name }} · 产品管理员</h2>
      <button aria-label="关闭" :disabled="saving" @click="close">关闭</button>
    </div>
    <p v-if="message" role="status">{{ message }}</p>
    <p v-else-if="rosterChanges" role="status">名单已更新，请核对后再保存。新增：{{ names(rosterChanges.added) }}。撤销：{{ names(rosterChanges.removed) }}。</p>
    <p v-if="error" role="alert">{{ error }} <button :disabled="saving || loading" @click="refresh">重试读取</button></p>
    <p v-else-if="loading" role="status">正在核对名单…</p>
    <template v-if="roster">
      <fieldset :disabled="saving || loading">
        <legend>当前管理员 · {{ roster.items.length }} 人</legend>
        <small v-if="!roster.items.length">尚未指定管理员</small>
        <div class="people">
          <label v-for="row in roster.items" :key="row.membership_id">
            <input type="checkbox" :checked="selected.has(row.membership_id)" @change="toggle(row)">
            {{ row.display_name }} <span v-if="paused(row)" class="DISABLED">暂停</span>
            <small>{{ identity(row) }}</small>
          </label>
        </div>
        <div class="bar"><strong>查找成员</strong>
          <form class="inline" @submit.prevent="search()">
            <input type="search" v-model="keyword" aria-label="搜索成员" placeholder="姓名、手机号或后四位">
            <button><Icon name="search"/>查询</button>
          </form>
        </div>
        <p v-if="candidateError" role="alert">{{ candidateError }} <button @click="search()">重试搜索</button></p>
        <small v-else-if="!page">正在读取成员…</small>
        <small v-else-if="!matches.length && !candidates?.length">本页没有匹配的管理员或可添加的成员</small>
        <div class="people">
          <button v-for="row in matches" :key="row.membership_id" @click="toggle(row)">
            {{ selected.has(row.membership_id) ? '撤销' : '保留' }}在册管理员
            {{ personLabel(row) }}{{ paused(row) ? ' · 暂停' : '' }}
          </button>
          <label v-for="row in candidates" :key="row.membership_id">
            <input type="checkbox" :checked="selected.has(row.membership_id)" @change="toggle(row)">
            {{ row.display_name }} <small>{{ identity(row) }}</small>
          </label>
        </div>
        <footer v-if="page && (page.total > page.size || page.page > 1)">
          <button :disabled="page.page === 1" @click="search(page.page - 1)">上一页</button>第 {{ page.page }} 页
          <button :disabled="page.page * page.size >= page.total" @click="search(page.page + 1)">下一页</button>
        </footer>
        <div class="summary">
          <div class="inline"><strong>已选 {{ selected.size }} 人</strong>
            <button :disabled="!selected.size" @click="selected.clear()">清空选择</button></div>
          <div v-if="additions.length">新增
            <button v-for="row in additions" :key="row.membership_id" :aria-label="'取消新增' + personLabel(row)"
              @click="toggle(row)">{{ personLabel(row) }} ×</button>
          </div>
          <div v-if="removals.length">撤销 · {{ names(removals) }}</div>
        </div>
      </fieldset>
    </template>
    <footer>
      <button :disabled="saving" @click="close">取消</button>
      <button :class="selected.size ? 'primary' : 'danger'" :disabled="!changed || saving || loading || !!error"
        @click="save">{{ saving ? '正在核对…' : !selected.size && changed ? '撤销全部管理员' : '保存名单' }}</button>
    </footer>
  </dialog>
</template>

<style scoped>
dialog { width:min(680px, 94vw) }
fieldset { min-width:0; border:0; padding:0; margin:0 }
legend { font-weight:600; padding:0 0 10px }
.people { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr)); gap:6px;
  max-height:23vh; overflow:auto; margin:0 0 16px }
.people label { display:flex; align-items:center; gap:9px; padding:10px; background:#f2f6f5; border-radius:10px; cursor:pointer }
.people label:has(:checked) { background:#e2f5ef; color:#00594f }
.people input { width:18px; height:18px; min-height:0; flex:none; accent-color:#006e61 }
.people button, .people label, dialog p { overflow-wrap:anywhere; white-space:normal }
.people small { margin:0 0 0 auto }
.summary { margin-top:16px; padding:12px; background:#f2f6f5; border-radius:12px; overflow-wrap:anywhere }
.summary button { min-height:32px; padding:4px 9px; font-size:13px; margin:3px }
.summary .inline { justify-content:space-between }
</style>
