<script setup lang="ts">
import { ref, computed } from 'vue'
import { api, type Product } from './api'
import ProductEntry from './ProductEntry.vue'
import Editor from './Editor.vue'
import Records from './Records.vue'

const list = ref<{refresh():void}>()
const mode = ref<'新建产品'|'编辑名称'|'停用产品'|'启用产品'>()
const entryProduct = ref<Product>()
const item = ref<Product>()
const name = ref('')
const code = ref('')
const notice = ref('')
const valid = computed(() => /^[A-Z][A-Z0-9_]{0,31}$/.test(code.value) && code.value !== 'IAM_ADMIN')
function open(action:typeof mode.value, row?:Product) {
  notice.value = ''
  item.value = row
  name.value = row?.product_name || ''
  code.value = row?.product_code || ''
  mode.value = action
}
async function save() {
  const product_name = name.value.trim()
  if (!item.value) {
    await api('products','POST',{product_name,product_code:code.value})
    notice.value = '已创建产品「' + product_name + '」，可按编码 ' + code.value + ' 查询。'
  } else {
    const change = mode.value === '编辑名称' ? {product_name} :
      {status:item.value.status === 'ACTIVE' ? 'DISABLED' : 'ACTIVE'}
    await api('products/' + item.value.product_id,'PATCH',change)
  }
  mode.value = undefined
  list.value?.refresh()
}
</script>
<template>
  <p v-if="notice" class="panel" role="status">{{ notice }}</p>
  <!-- @vue-generic {Product} -->
  <Records ref="list" title="产品列表" path="products" search="产品名称或编码">
    <template #tools><button class="primary" @click="open('新建产品')">新建产品</button></template>
    <template #head><th>产品名称</th><th>产品编码</th><th>产品入口地址</th><th>全局状态</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.product_id">
        <td>{{ row.product_name }}</td><td>{{ row.product_code }}</td>
        <td>{{ row.entry_url || '未配置' }}</td>
        <td><span :class="row.status">{{ row.status === 'ACTIVE' ? '启用中' : '已停用' }}</span></td>
        <td><button @click="entryProduct = row">配置入口</button>
          <button @click="open('编辑名称', row)">编辑名称</button>
          <button @click="open(row.status === 'ACTIVE' ? '停用产品' : '启用产品', row)">{{ row.status === 'ACTIVE' ? '停用' : '启用' }}</button></td>
      </tr>
    </template>
  </Records>
  <ProductEntry v-if="entryProduct" :product="entryProduct" @close="entryProduct=undefined"
    @saved="entryProduct=undefined; list?.refresh()" />
  <Editor v-if="mode" :title="mode" :submit="save" :action="mode" :danger="mode==='停用产品'"
    :disabled="!valid || !name.trim()" @close="mode=undefined">
    <template v-if="!item || mode==='编辑名称'">
      <label>产品名称<input required v-model="name"></label>
      <label>产品编码<input required v-model.trim="code" :readonly="!!item" maxlength="32"></label>
      <small v-if="!valid">以大写字母开头，最多 32 位，允许大写字母、数字和下划线。不可使用 IAM_ADMIN。</small>
    </template>
    <p v-else>确认{{ mode }}「{{ name }}」？{{ mode==='停用产品' ? '所有租户的该产品将停止访问，现有会话失效。' : '已停用的订阅不会自动启用，旧会话不会恢复。' }}</p>
  </Editor>
</template>
