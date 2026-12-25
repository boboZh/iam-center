<script setup lang="ts">
import { ref } from 'vue'
import { message, post } from './api'
import { PortalError, useRetryAfter } from './context'

const props = withDefaults(defineProps<{
  csrf: string
  request: { purpose: 'ACCEPT_INVITATION'; invitation_token: string }
    | { purpose: 'LOGIN' | 'RESET_PASSWORD'; phone: string } | { purpose: 'SET_PASSWORD' }
  busy: boolean
  active?: boolean
}>(), { active: true })
const code = defineModel<string>({ required: true })
const sending = defineModel<boolean>('sending', { required: true })
const emit = defineEmits<{ error: [text: string] }>()
const { remaining, start, backOff } = useRetryAfter()
const sent = ref(false)

async function send() {
  if (props.busy || sending.value || remaining.value || props.active === false) return
  if ('phone' in props.request && !/^\s*(?:\+86\s*)?(?:[0-9]\s*){11}$/.test(props.request.phone)) {
    emit('error', '请输入 11 位手机号。')
    return
  }
  sending.value = true
  emit('error', '')
  try {
    await post('sms/send', props.csrf, props.request)
    code.value = ''
    sent.value = true
    start(60)
  } catch (failure) {
    backOff(failure)
    if (props.request.purpose === 'ACCEPT_INVITATION' && failure instanceof PortalError
        && ['INVALID_CREDENTIALS', 'SESSION_REVOKED'].includes(failure.code)) {
      emit('error', '邀请链接或核验会话已失效，请重新打开原邀请。')
      return
    }
    const unavailable = failure instanceof PortalError && failure.code === 'AUTH_STATE_UNAVAILABLE'
    emit('error', unavailable && props.request.purpose === 'LOGIN' ? '短信服务暂不可用，已设置密码的用户可切换为密码登录。' : message(failure))
  } finally {
    sending.value = false
  }
}
</script>

<template>
  <div class="sms">
    <label for="sms-code">短信验证码</label>
    <div class="code-row">
      <input id="sms-code" v-model="code" inputmode="numeric" autocomplete="one-time-code"
        placeholder="6 位验证码" pattern="[0-9]{6}" maxlength="6" :disabled="active === false || sending || busy" required />
      <button type="button" :disabled="busy || sending || !!remaining" @click="send">
        {{ sending ? '发送中…' : remaining ? remaining + ' 秒后重发' : sent ? '重新发送' : '获取验证码' }}
      </button>
    </div>
  </div>
</template>
