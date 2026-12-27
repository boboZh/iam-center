<script setup lang="ts">
import { ref } from 'vue'
import Editor from './Editor.vue'
import type { Credential } from './api'
const props = defineProps<{ value:Credential; guided?:boolean }>()
defineEmits<{close:[]}>()
const feedback = ref('')
async function copy() {
  try {
    await navigator.clipboard.writeText(props.value.username + '\n' + props.value.initial_password)
    feedback.value = '已复制账号和密码'
  } catch { feedback.value = '无法访问剪贴板，请手动复制。' }
}
</script>
<template>
  <Editor title="初始凭证" @close="$emit('close')">
    <p>密码仅展示一次，请妥善交付给本人。</p>
    <small v-if="guided">关闭后可为新租户开通产品订阅，也可跳过。</small>
    <label>登录账号<input readonly :value="value.username"></label>
    <label>初始密码<input readonly :value="value.initial_password"></label>
    <button type="button" class="primary" @click="copy">一键复制账号及密码</button>
    <small role="status">{{ feedback }}</small>
  </Editor>
</template>
