<script setup lang="ts">
import { ref } from 'vue'
import { can } from '../api'
import NodeBrowser from './NodeBrowser.vue'
import NodeDetails from './NodeDetails.vue'
import type { OrgNode } from './model'
const selected = ref('')
const archived = ref(false)
const generation = ref(0)
const message = ref('')
function pick(node:OrgNode) {
  selected.value = node.id
  archived.value = node.status === 'ARCHIVED'
  message.value = ''
}
function reconcile(items:OrgNode[]) {
  // 只认当前页明确返回的归档终态，不能根据搜索缺行或祖先状态推断。
  if (!selected.value || archived.value) return
  if (items.some(n => n.id === selected.value && n.status === 'ARCHIVED')) {
    selected.value = ''
    message.value = '节点已归档，原输入已清除。'
  }
}
function refresh(id='', notice='') {
  archived.value = false
  message.value = notice
  selected.value = id
  generation.value++
}
</script>
<template>
  <div class="org-layout">
    <section class="panel">
      <div class="bar"><h2>组织树</h2><button @click="refresh()">刷新</button></div>
      <NodeBrowser :key="generation" :selected="selected" @pick="pick" @page="reconcile" />
    </section>
    <div>
      <p v-if="message" class="org-note" role="status">{{ message }}</p>
      <NodeDetails v-if="selected" :key="generation+':'+selected+':'+archived" :id="selected" @saved="refresh($event,'已保存')"
        @page="reconcile" @close="refresh('',$event)" />
      <section v-else class="panel empty"><h2>选择组织节点</h2>
        <p v-if="can('org.create')">还没有门店？选择总部，点击「新建门店」。</p>
        <p v-else>选择左侧或上方的节点，查看组织信息。</p>
      </section>
    </div>
  </div>
</template>
