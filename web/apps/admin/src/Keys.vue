<script setup lang="ts">
import { ref } from 'vue'
import Records from './Records.vue'
import Editor from './Editor.vue'
import { api } from './api'

interface Key {
  kid:string
  status:'ACTIVE'|'VERIFY_ONLY'|'RETIRED'
  activated_at:number
  verify_until:number|null
}
const list = ref<{refresh():void}>()
const confirming = ref(false)
const active = ref('')
async function rotate() {
  const key = await api<Key>('keys/rotate','POST')
  active.value = key.kid
  confirming.value = false
  list.value?.refresh()
}
</script>
<template>
  <p v-if="active" class="panel" role="status">轮换成功，新密钥标识为 {{ active }}</p>
  <!-- @vue-generic {Key} -->
  <Records title="签名密钥列表" path="keys" ref="list">
    <template #tools><button class="primary" @click="confirming=true">轮换签名密钥</button></template>
    <template #head><th>密钥标识（kid）</th><th>状态</th><th>启用时间</th><th>验签截止时间</th></template>
    <template #default="{items}">
      <tr v-for="key in items" :key="key.kid">
        <td>{{ key.kid }}</td>
        <td><span :class="key.status==='ACTIVE' ? 'ACTIVE' : 'DISABLED'">{{ {ACTIVE:'签名中',VERIFY_ONLY:'仅验签',RETIRED:'已退役'}[key.status] }}</span></td>
        <td>{{ new Date(key.activated_at*1000).toLocaleString() }}</td>
        <td>{{ key.verify_until===null ? '—' : new Date(key.verify_until*1000).toLocaleString() }}</td>
      </tr>
    </template>
  </Records>
  <Editor v-if="confirming" title="轮换签名密钥" action="确认轮换" :submit="rotate" danger @close="confirming=false">
    <p>新密钥将立即用于签发令牌。原密钥进入仅验签状态，30 分钟后停止验签。确认继续？</p>
  </Editor>
</template>
