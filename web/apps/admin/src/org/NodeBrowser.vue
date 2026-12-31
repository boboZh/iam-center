<script setup lang="ts">
import { computed, ref } from 'vue'
import Branch from './Branch.vue'
import { kinds, states, type OrgNode } from './model'
import './org.css'
defineProps<{ selected?:string; blocked?:(n:OrgNode)=>boolean }>()
defineEmits<{pick:[node:OrgNode]; page:[items:OrgNode[]]}>()
const query = ref('')
const kind = ref('')
const status = ref('')
const filter = computed(() => {
  const p = new URLSearchParams()
  if (query.value.trim()) p.set('query',query.value.trim())
  if (kind.value) p.set('kind',kind.value)
  if (status.value) p.set('status',status.value)
  return p.toString()
})
</script>
<template>
  <div class="org-browser">
    <input v-model="query" type="search" aria-label="搜索节点" placeholder="搜索名称或门店编码">
    <div class="inline">
      <select v-model="kind" aria-label="节点类型"><option value="">全部类型</option>
        <option v-for="(text,key) in kinds" :key="key" :value="key">{{ text }}</option>
      </select>
      <select v-model="status" aria-label="节点状态"><option value="">全部状态</option>
        <option v-for="(text,key) in states" :key="key" :value="key">{{ text }}</option>
      </select>
    </div>
    <Branch :key="filter" :filter="filter" :selected="selected" :blocked="blocked"
      @pick="$emit('pick',$event)" @page="$emit('page',$event)" />
  </div>
</template>
