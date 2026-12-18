<script setup lang="ts">
import { RouterLink } from 'vue-router'
import type { Page } from './index'

defineProps<{ title: string; pages: Page[]; page: Pick<Page, 'name' | 'description'> }>()
</script>

<template>
  <header>
    <svg width="32" height="36" viewBox="0 0 32 36" fill="none" aria-hidden="true">
      <path d="M16 1 31 7v10q0 11-15 18Q1 28 1 17V7Z" fill="#2555cd" />
      <path d="m9 17 5 5 9-10" stroke="white" stroke-width="3" />
    </svg>
    {{ title }}
    <span>开发预览</span>
  </header>
  <main>
    <nav aria-label="页面导航">
      <RouterLink v-for="item in pages" :key="item.path" :to="item.path">
        {{ item.name }}
      </RouterLink>
    </nav>
    <section>
      <small>IAM / {{ title }}</small>
      <h1>{{ page.name }}</h1>
      <p>{{ page.description }}</p>
      <footer>当前仅展示页面结构，尚未连接服务。</footer>
    </section>
  </main>
</template>

<style>
body { margin: 0; background: #f4f7fc; color: #162745; font: 16px/1.65 system-ui, sans-serif; }
header { display: flex; align-items: center; gap: 12px; padding: 18px 5%; background: white; border-bottom: 1px solid #dde5f1; font-size: 20px; font-weight: 600; }
header span { margin-left: auto; background: #eef4ff; color: #2555bd; padding: 4px 12px; border-radius: 16px; font-size: 13px; }
main { display: grid; grid-template-columns: 210px 1fr; width: min(90%, 960px); margin: 10vh auto; gap: 32px; }
nav { display: flex; flex-direction: column; gap: 6px; }
a { padding: 12px 18px; text-decoration: none; color: #43536c; border-radius: 8px; }
a:hover { background: #e5edfc; }
.router-link-active { background: #2555cd; color: white; }
section { padding: clamp(24px, 5vw, 56px); background: white; border: 1px solid #dde5f1; border-radius: 16px; }
small { color: #2555bd; letter-spacing: .08em; }
h1 { margin: 16px 0; }
p, footer { color: #53647b; }
footer { margin-top: 64px; padding-top: 20px; border-top: 1px solid #dde5f1; font-size: 14px; }
@media (max-width: 680px) {
  main { grid-template-columns: 1fr; margin: 24px auto; gap: 16px; }
  nav { flex-direction: row; flex-wrap: wrap; }
  a { padding: 8px; font-size: 14px; }
}
</style>
