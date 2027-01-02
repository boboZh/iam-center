<script setup lang="ts">
import { usePage } from './model'
const props=defineProps<{id:string}>()
const {rows,busy,next,error,load}=usePage<{membership_id:string;display_name:string;phone_masked:string;status:string}>(
  ()=>'roles/'+props.id+'/holders?limit=30')
</script>
<template>
  <section>
    <h3>全企持有人</h3>
    <div v-for="row in rows" :key="row.membership_id" class="org-row">
      <span>{{row.display_name}}<small>{{row.phone_masked}}</small></span>
      <span :class="row.status">{{row.status==='DISABLED'?'已禁用':'正常'}}</span>
    </div>
    <p v-if="error" role="alert">{{error}}</p><p v-else-if="busy">正在读取…</p>
    <p v-else-if="!rows.length" class="empty">暂无持有人</p>
    <button v-if="next" @click="load(true)">加载更多</button>
  </section>
</template>
