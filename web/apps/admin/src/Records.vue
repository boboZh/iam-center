<script setup lang="ts" generic="T">
import { ref, shallowRef, watch } from 'vue'
import { api, explain, type Page } from './api'
import Icon from './Icon.vue'

const props = defineProps<{ path:string; title:string; search?:string }>()
const emit = defineEmits<{refresh:[]}>()
const result = shallowRef<Page<T>>()
const error = ref('')
const input = ref('')
let filter = ''
let sequence = 0
async function load(page = 1) {
  const id = ++sequence
  result.value = undefined
  error.value = ''
  const query = new URLSearchParams({page:String(page), size:'20'})
  if (filter) query.set('keyword',filter)
  try {
    const data = await api<Page<T>>(props.path + (props.path.includes('?') ? '&' : '?') + query)
    if (sequence === id) result.value = data
  } catch (e) { if (sequence === id) error.value = explain(e) }
}
function search() { filter = input.value.trim(); load() }
function refresh() {
  load(result.value?.page)
  emit('refresh')
}
defineExpose({ refresh })
watch(() => props.path, () => { input.value = ''; search() }, {immediate:true})
</script>

<template>
  <section class="panel">
    <div class="bar">
      <h2>{{ title }} <small v-if="result">共 {{ result.total }} 条</small></h2>
      <form v-if="props.search" class="inline" @submit.prevent="search">
        <input type="search" :aria-label="props.search" :placeholder="props.search" v-model="input">
        <button><Icon name="search"/>查询</button>
      </form>
      <slot name="tools"/>
      <button aria-label="刷新列表" @click="refresh"><Icon name="refresh-cw"/></button>
    </div>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="!result" role="status">正在读取…</p>
    <p v-else-if="!result.items.length" class="empty">暂无匹配记录</p>
    <div v-else class="scroll">
      <table><thead><tr><slot name="head"/></tr></thead>
        <tbody><slot :items="result.items"/></tbody>
      </table>
    </div>
    <footer v-if="result && (result.total > result.size || result.page > 1)">
      <button :disabled="result.page === 1" @click="load(result.page-1)">上一页</button>
      第 {{ result.page }} 页
      <button :disabled="result.page * result.size >= result.total" @click="load(result.page+1)">下一页</button>
    </footer>
  </section>
</template>
