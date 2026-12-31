<script setup lang="ts">
import { ref } from 'vue'
import { kinds, states, label, trail, usePage, type OrgNode } from './model'
const props = defineProps<{filter:string; parent?:string; selected?:string; blocked?:(n:OrgNode)=>boolean}>()
const emit = defineEmits<{pick:[node:OrgNode]; page:[items:OrgNode[]]}>()
const open = ref(new Set<string>())
const {rows,error,next,busy,load} = usePage<OrgNode>(
  () => 'nodes?' + (props.parent ? 'parent_id='+props.parent : props.filter),
  page => emit('page',page.items))
</script>
<template>
  <ul class="org-tree">
    <li v-for="n in rows" :key="n.id">
      <div class="org-row" :class="{chosen:selected===n.id}">
        <button v-if="n.kind!=='STORE'" :aria-expanded="open.has(n.id)" :aria-label="(open.has(n.id)?'收起':'展开')+n.name"
          @click="open.has(n.id) ? open.delete(n.id) : open.add(n.id)">{{ open.has(n.id) ? '−' : '+' }}</button>
        <button class="org-item" :disabled="blocked?.(n)" @click="$emit('pick',n)">
          <span class="org-code">{{ label(n) }}<small>{{ kinds[n.kind] }} {{ filter && trail(n) ? '· '+trail(n) : '' }}</small></span>
          <span v-if="n.effective_status!=='ACTIVE'" class="DISABLED">{{ states[n.effective_status] }}</span>
        </button>
      </div>
      <Branch v-if="open.has(n.id)" filter="" :parent="n.id" :selected="selected" :blocked="blocked"
        @pick="$emit('pick',$event)" @page="$emit('page',$event)" />
    </li>
    <li v-if="error" role="alert">{{ error }} <button @click="load()">重新加载</button></li>
    <li v-else-if="busy" role="status">正在加载…</li>
    <li v-else-if="!rows.length"><small>{{ parent ? '暂无下级节点' : '暂无匹配的节点' }}</small></li>
    <li v-if="next"><button @click="load(true)">加载更多</button></li>
  </ul>
</template>
