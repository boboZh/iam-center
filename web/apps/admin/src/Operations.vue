<script setup lang="ts">
import { ref } from 'vue'
import { api, Failure } from './api'
import Editor from './Editor.vue'
import Records from './Records.vue'

interface Guard { state_key:string; operation_id:string; created_at:number }
interface Outbox { state_key:string; guard_id:string|null; retry_count:number; next_retry_at:number; last_error:string|null }

const guards = ref<{refresh():void}>()
const outbox = ref<{refresh():void}>()
const selected = ref<Guard|Outbox>()
const notice = ref('')

async function confirm() {
  const task = selected.value!
  const state_key = task.state_key
  try {
    if ('operation_id' in task) {
      await api('auth-state/guards/recover','POST',{state_key,operation_id:task.operation_id})
      notice.value = '已恢复保护状态'
    } else {
      await api('auth-state/outbox/retry','POST',{state_key})
      notice.value = '补偿重试成功'
    }
  } catch (failure) {
    if (failure instanceof Failure) {
      if (failure.status===404) throw new Failure(404,failure.code,'未找到记录或权威数据，请关闭后刷新列表并核对。')
      if (failure.status===409) throw new Failure(409,failure.code,'状态已变化，请刷新后检查操作归属和保护版本。')
      if (failure.status===503) throw new Failure(503,failure.code,'依赖服务不可用。请先排查数据库与 Redis，再核对状态。')
    }
    throw failure
  }
  selected.value = undefined
  guards.value?.refresh()
  outbox.value?.refresh()
}
function review(row:Guard|Outbox) {
  notice.value = ''
  selected.value = row
}
</script>
<template>
  <p v-if="notice" class="panel" role="status">{{ notice }}</p>
  <!-- @vue-generic {Outbox} -->
  <Records path="auth-state/outbox" title="待补偿记录 · Outbox" ref="outbox">
    <template #head><th>状态键与保护 ID</th><th>重试次数</th><th>下次重试时间</th><th>最近错误</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.state_key">
        <td>{{ row.state_key }}<small v-if="row.guard_id">{{ row.guard_id }}</small></td>
        <td>{{ row.retry_count }}</td>
        <td>{{ new Date(row.next_retry_at*1000).toLocaleString() }}<small>死信不自动重试</small></td>
        <td>{{ row.last_error || '—' }}</td>
        <td><button @click="review(row)">重试补偿</button></td>
      </tr>
    </template>
  </Records>
  <!-- @vue-generic {Guard} -->
  <Records path="auth-state/guards" title="超时保护 · Guard" ref="guards">
    <template #head><th>状态键</th><th>操作 ID</th><th>创建时间</th><th>操作</th></template>
    <template #default="{items}">
      <tr v-for="row in items" :key="row.state_key">
        <td>{{ row.state_key }}</td><td>{{ row.operation_id }}</td><td>{{ new Date(row.created_at*1000).toLocaleString() }}</td>
        <td><button @click="review(row)">恢复保护</button></td>
      </tr>
    </template>
  </Records>
  <Editor v-if="selected" :title="'operation_id' in selected ? '恢复超时保护' : '重试补偿任务'"
    :action="'operation_id' in selected ? '确认恢复' : '确认重试'" :submit="confirm" danger @close="selected=undefined">
    <div>状态键<small>{{ selected.state_key }}</small></div>
    <template v-if="'operation_id' in selected">
      <div>操作 ID<small>{{ selected.operation_id }}</small></div>
      <p>请确认该操作已超时。系统将按数据库当前状态恢复此键，并清理同一操作的保护记录。</p>
    </template>
    <p v-else>请确认已排除依赖故障或状态冲突。系统将立即重试此键的补偿任务。</p>
  </Editor>
</template>
