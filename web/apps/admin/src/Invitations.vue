<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, explain, Failure, invitationProducts, phoneNumber, user, type Product } from './api'
import Records from './Records.vue'
import Editor from './Editor.vue'

const props = defineProps<{ openOnMount: boolean }>()
const labels = { PENDING: '待接受', ACCEPTED: '已接受', REVOKED: '已撤销', EXPIRED: '已过期' }
interface Invitation {
  invitation_id: string
  phone_masked: string
  member_name: string | null
  target_product_ids: string[]
  status: keyof typeof labels
  created_at: number
  expires_at: number
}
interface Link { invitation: Invitation; invitation_url: string }

const tenant = user.value!
const path = 'tenants/' + tenant.tenant_id + '/invitations'
const list = ref<{ refresh(): void }>()
const filter = ref('')
const action = ref<'邀请成员' | '撤销邀请' | '重新生成链接'>()
const selected = ref<Invitation>()
const products = ref<Product[]>([])
const loading = ref(false)
const productError = ref('')
const phone = ref('')
const name = ref('')
// 仅新建时默认全选。手动取消后，即使刷新订阅也不重新勾选。
const selection = ref<string[]>()
const productIds = computed({
  get: () => {
    const available = products.value.map(item => item.product_id)
    return selection.value?.filter(id => available.includes(id)) ?? available
  },
  set: (ids: string[]) => { selection.value = ids },
})
const link = ref<Link>()
const feedback = ref('')
const time = (seconds: number) => new Date(seconds * 1000).toLocaleString()
const text = computed(() => {
  if (!link.value) return ''
  const { invitation, invitation_url } = link.value
  return '邀请你加入「' + tenant.tenant_name + '」，请在 ' + time(invitation.expires_at)
    + ' 前使用受邀手机号确认加入。\n' + invitation_url
})

function productLabel(item: Product) {
  return `${item.product_name} · ${item.product_code}`
}

function targetProductLabel(ids: string[]) {
  if (!ids.length) return '仅加入企业'
  return ids.map(id => {
    const target = products.value.find(item => item.product_id === id)
    return target ? productLabel(target) : '指定产品（当前不可查）'
  }).join('、')
}

async function loadProducts() {
  if (loading.value) return
  loading.value = true
  productError.value = ''
  try {
    products.value = await invitationProducts()
  } catch (error) {
    products.value = []
    productError.value = explain(error)
  } finally {
    loading.value = false
  }
}
onMounted(() => props.openOnMount ? create() : loadProducts())

function create() {
  selected.value = undefined
  action.value = '邀请成员'
  phone.value = name.value = ''
  selection.value = undefined
  loadProducts()
}

function update(row: Invitation, operation: '撤销邀请' | '重新生成链接') {
  selected.value = row
  action.value = operation
}

async function save() {
  try {
    if (!selected.value) {
      link.value = await api<Link>(path, 'POST', {
        phone: phoneNumber(phone.value),
        member_name: name.value.trim() || undefined,
        target_product_ids: productIds.value,
      })
    } else {
      const target = path + '/' + selected.value.invitation_id
      if (action.value === '撤销邀请') await api(target + '/revoke', 'POST')
      else link.value = await api<Link>(target + '/resend', 'POST')
    }
  } catch (error) {
    if (error instanceof Failure && error.status === 409) {
      list.value?.refresh()
      throw new Failure(409, error.code, selected.value
        ? '邀请状态已变化，请关闭弹窗后核对最新记录。' : '该手机号已有待接受邀请或已是企业成员。')
    }
    if (error instanceof Failure && error.code === 'PRODUCT_NOT_SUBSCRIBED') {
      selection.value = productIds.value
      loadProducts()
      throw new Failure(error.status, error.code, '产品或订阅已失效，请重新确认目标产品。')
    }
    throw error
  }
  feedback.value = phone.value = name.value = ''
  action.value = undefined
  list.value?.refresh()
}

async function copy(content: string, label: string) {
  try {
    await navigator.clipboard.writeText(content)
    feedback.value = label + '已复制'
  } catch {
    feedback.value = '无法访问剪贴板，请从上方手动复制。'
  }
}
</script>

<template>
  <!-- @vue-generic {Invitation} -->
  <Records ref="list" :path="path + (filter ? '?status=' + filter : '')" title="邀请记录">
    <template #tools>
      <div class="inline">
        <select v-model="filter" aria-label="邀请状态">
          <option value="">全部状态</option>
          <option v-for="(label,key) in labels" :key="key" :value="key">{{ label }}</option>
        </select>
        <button class="primary" @click="create">邀请成员</button>
      </div>
    </template>
    <template #head><th>受邀人</th><th>目标产品</th><th>创建时间</th><th>有效期至</th><th>状态</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.invitation_id">
        <td>{{ row.member_name || '未填写姓名' }}<small>{{ row.phone_masked }}</small></td>
        <td>{{ targetProductLabel(row.target_product_ids) }}</td>
        <td>{{ time(row.created_at) }}</td><td>{{ time(row.expires_at) }}</td>
        <td><span :class="row.status === 'PENDING' ? 'warning' : row.status === 'ACCEPTED' ? 'ACTIVE' : 'DISABLED'">{{ labels[row.status] }}</span></td>
        <td v-if="row.status === 'PENDING'">
          <button @click="update(row, '重新生成链接')">重新生成</button>
          <button @click="update(row, '撤销邀请')">撤销</button>
        </td>
        <td v-else>—</td>
      </tr>
    </template>
  </Records>
  <Editor v-if="action" :title="action" :submit="save" :danger="!!selected" :disabled="!selected && (loading || !!productError)"
    :action="selected ? action : '生成邀请链接'" @close="action = undefined">
    <template v-if="!selected">
      <label>手机号<input v-model="phone" type="tel" required pattern="\s*(?:\+86\s*)?(?:[0-9]\s*){11}" autocomplete="off"></label>
      <label>成员姓名（选填）<input v-model="name" autocomplete="off"></label>
      <div role="group" aria-labelledby="product-title">
        <strong id="product-title">目标产品（可多选）</strong>
        <small>默认全选，可取消勾选。所选产品会自动开通基础访问，全部取消则仅加入企业。</small>
        <small v-if="loading">正在读取产品…</small>
        <div v-else-if="products.length" class="targets">
          <label v-for="item in products" :key="item.product_id">
            <input v-model="productIds" type="checkbox" :value="item.product_id">
            {{ productLabel(item) }}
          </label>
        </div>
        <small v-else-if="!productError">当前企业暂无可选产品。</small>
      </div>
      <p v-if="productError" role="alert">产品列表读取失败。{{ productError }}
        <button type="button" @click="loadProducts">重试</button>
      </p>
      <small>链接有效期为 7 天，请手动复制并发送。对方确认后才会加入企业。</small>
    </template>
    <template v-else>
      <strong>{{ selected.phone_masked }} · {{ targetProductLabel(selected.target_product_ids) }}</strong>
      <p>原链接将立即失效。{{ action === '撤销邀请' ? '确认撤销本次邀请？' : '请将新链接重新发送给受邀人。' }}</p>
    </template>
  </Editor>
  <Editor v-if="link" title="邀请链接已生成" @close="link = undefined">
    <strong>{{ link.invitation.phone_masked }} · {{ targetProductLabel(link.invitation.target_product_ids) }}</strong>
    <small>链接仅本次展示，请复制后再关闭。系统不会自动发送短信。</small>
    <label>邀请文案<textarea readonly rows="5" :value="text"></textarea></label>
    <div class="inline">
      <button type="button" @click="copy(link.invitation_url, '链接')">复制链接</button>
      <button type="button" class="primary" @click="copy(text, '邀请文案')">复制文案</button>
    </div>
    <small role="status">{{ feedback }}</small>
  </Editor>
</template>

<style scoped>
.targets { margin-top: 10px; max-height: 200px; overflow: auto; display: grid; gap: 6px; }
.targets label { grid-template-columns: auto 1fr; align-items: center; gap: 10px; padding: 10px;
  border: 1px solid #d6e2df; border-radius: 9px; cursor: pointer; }
.targets label:has(:checked) { background: #ebfbf8; border-color: #006e61; }
.targets input { width: 18px; height: 18px; min-height: 0; margin: 0; accent-color: #006e61; }
</style>
