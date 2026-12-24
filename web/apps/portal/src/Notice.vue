<script setup lang="ts">
import { useRoute } from 'vue-router'
const route = useRoute()
</script>

<template>
  <template v-if="route.path === '/forbidden' || route.path === '/denied'">
    <h1>{{ route.path === '/forbidden' ? '没有可用租户' : '当前账号无法进入应用' }}</h1>
    <p>请联系管理员，确认你的成员资格、管理权限或产品订阅是否有效，再从原应用登录。</p>
  </template>
  <template v-else-if="route.path === '/oauth/callback'">
    <h1>继续授权</h1>
    <p role="status">登录成功后将返回原应用。若未跳转，请从原应用重新发起登录。</p>
  </template>
  <template v-else><h1>页面不存在</h1><p>请从原应用重新进入。</p></template>
</template>
