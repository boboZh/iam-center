<script setup lang="ts">
import { reactive, ref } from 'vue'
import Records from './Records.vue'
import Editor from './Editor.vue'

interface Audit {
  id:string; request_id:string; actor_id:string|null; tenant_id:string|null; action:string
  target:string; result:string; summary:string|null; created_at:number
}
const filters = reactive({action:'', actor_id:'', tenant_id:'', request_id:''})
const path = ref('audit-logs')
const item = ref<Audit>()
const list = ref<{refresh():void}>()
function search() {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(filters)) {
    if (value.trim()) params.set(key,value.trim())
  }
  const next = params.size ? 'audit-logs?' + params : 'audit-logs'
  if (path.value === next) list.value?.refresh()
  else path.value = next
}
function clear() {
  filters.action = filters.actor_id = filters.tenant_id = filters.request_id = ''
  search()
}
</script>
<template>
  <form class="panel inline" @submit.prevent="search">
    <input v-model="filters.action" aria-label="操作类型" placeholder="操作类型">
    <input v-model="filters.actor_id" aria-label="操作者 ID" placeholder="操作者 ID">
    <input v-model="filters.tenant_id" aria-label="租户 ID" placeholder="租户 ID">
    <input v-model="filters.request_id" aria-label="请求 ID" placeholder="请求 ID">
    <button class="primary">查询</button><button type="button" @click="clear">清空</button>
  </form>
  <!-- @vue-generic {Audit} -->
  <Records ref="list" :path="path" title="操作记录">
    <template #head><th>操作时间 ↑</th><th>操作类型</th><th>对象</th><th>结果</th><th>详情</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.id">
        <td>{{ new Date(row.created_at*1000).toLocaleString() }}</td>
        <td>{{ row.action }}</td><td>{{ row.target }}</td>
        <td><span :class="row.result==='SUCCESS'?'ACTIVE':'warning'">{{ row.result==='SUCCESS'?'成功':row.result==='FAILURE'?'失败':row.result }}</span></td>
        <td><button @click="item=row">查看详情</button></td>
      </tr>
    </template>
  </Records>
  <Editor v-if="item" title="审计详情" @close="item=undefined">
    <strong>{{ item.action }} · {{ item.result }}</strong>
    <div>请求 ID<small>{{ item.request_id }}</small></div>
    <div>操作者 ID<small>{{ item.actor_id || '—' }}</small></div>
    <div>租户 ID<small>{{ item.tenant_id || '—' }}</small></div>
    <div>操作对象<small>{{ item.target }}</small></div>
    <div>摘要<small>{{ item.summary || '—' }}</small></div>
  </Editor>
</template>
