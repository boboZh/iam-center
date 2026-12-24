<script setup lang="ts">
import { RouterView } from 'vue-router'
import wordmark from './assets/wordmark.svg'
import welcome from './assets/welcome.png'

const title = import.meta.env.VITE_PORTAL_TITLE || '统一认证门户'
document.title = title
</script>

<template>
  <main>
    <header><img :src="wordmark" alt="青楚" width="66" /><span>{{ title }}</span></header>
    <div class="panel">
      <aside aria-hidden="true">
        <svg viewBox="0 0 380 500" preserveAspectRatio="none">
          <circle cx="286" cy="98" r="54" fill="#f9f8e4" />
          <path fill="#abe7d7" d="M0 226Q85 235 180 149T380 115V500H0Z" />
          <path fill="#68cbbb" d="M0 125Q72 117 203 235T380 235V500H0Z" />
          <path fill="#209b8a" d="M380 203Q282 202 170 303T0 347V500H380Z" />
          <path fill="#006e61" d="M0 310Q70 288 210 390T380 380V500H0Z" />
        </svg>
        <img :src="welcome" alt="" />
      </aside>
      <section><RouterView /></section>
    </div>
  </main>
</template>
