<script setup lang="ts">
import { orgWaiting } from '../api'
import type { Impact } from './model'
defineProps<{ reference:string[]; impact?:Impact }>()
defineEmits<{ clear:[]; back:[]; confirm:[] }>()
</script>
<template>
  <section v-if="reference.length" class="org-note compare">
    <strong>冲突前原输入，仅供人工比对，未自动应用</strong>
    <p v-for="(line,i) in reference" :key="i">{{ line }}</p>
    <button @click="$emit('clear')">清除参考</button>
  </section>
  <section v-if="impact" class="org-note">
    <h3>影响预览</h3>
    <p>影响 {{ impact.affected_members }} 人 · {{ impact.affected_stores }} 家门店</p>
    <p>{{ impact.requires_relogin ? '受影响的成员需重新登录' : '无需重新登录' }}</p>
    <small v-if="impact.affected_samples.length">人员抽样 · {{ impact.affected_samples.map(s => s.display_name).join('、') }}</small>
      <small v-for="s in impact.affected_samples.filter(item=>item.role_ids?.length)" :key="s.membership_id">{{s.display_name}} · 涉及 {{s.role_ids.length}} 个角色</small>
    <footer>
      <button @click="$emit('back')">返回修改</button>
      <button class="primary" :disabled="orgWaiting" @click="$emit('confirm')">确认提交</button>
    </footer>
  </section>
</template>
