<script setup lang="ts">
// 仅保留阶段 8 切换前的旧生产入口。邀请流程不调用本组件。
import { ref } from 'vue'
import { api, phoneNumber, type Credential } from './api'
import Editor from './Editor.vue'
import Credentials from './Credentials.vue'

const props = defineProps<{ path: string }>()
const emit = defineEmits<{ saved: [notice: string] }>()
const open = ref(false)
const phone = ref('')
const name = ref('')
const created = ref<Credential>()

async function save() {
  const username = phoneNumber(phone.value)
  const result = await api<{ created: true; initial_password: string } | { created: false }>(props.path, 'POST',
    { phone: username, member_name: name.value.trim() || undefined })
  if (result.created) created.value = { username, initial_password: result.initial_password }
  open.value = false
  emit('saved', result.created ? '' : '已加入本租户，已有账号沿用原密码。')
}
</script>

<template>
  <button class="primary" @click="name = phone = ''; open = true">添加成员</button>
  <Editor v-if="open" title="添加成员" :submit="save" action="添加成员" @close="open = false">
    <label>手机号<input v-model="phone" type="tel" required pattern="\s*(?:\+86\s*)?(?:[0-9]\s*){11}" autocomplete="off"></label>
    <label>成员名称（选填）<input v-model="name"></label>
    <small>新账号只展示一次初始密码。已有或恢复的账号沿用原密码，恢复后默认为普通成员。</small>
  </Editor>
  <Credentials v-if="created" :value="created" @close="created = undefined" />
</template>
