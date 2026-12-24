<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { explain } from './api'
const props = defineProps<{title:string; submit?:()=>Promise<void>; action?:string; danger?:boolean; disabled?:boolean}>()
const emit = defineEmits<{close:[]}>()
const dialog = ref<HTMLDialogElement>()
const busy = ref(false)
const error = ref('')
onMounted(() => dialog.value?.showModal())
async function save() {
  if (!props.submit || busy.value || props.disabled) return
  busy.value = true
  error.value = ''
  try { await props.submit() }
  catch (failure) { error.value = explain(failure) }
  finally { busy.value = false }
}
</script>
<template>
  <dialog ref="dialog" :aria-label="title" @cancel.prevent="!busy && emit('close')">
    <h2>{{ title }}</h2>
    <form @submit.prevent="save">
      <fieldset :disabled="busy"><slot/></fieldset>
      <p v-if="error" role="alert">{{ error }}</p>
      <footer>
        <button type="button" :disabled="busy" @click="emit('close')">{{ submit ? '取消' : '关闭' }}</button>
        <button v-if="submit" :class="danger ? 'danger' : 'primary'" :disabled="busy || disabled">{{ busy ? '提交中…' : action || '保存' }}</button>
      </footer>
    </form>
  </dialog>
</template>
