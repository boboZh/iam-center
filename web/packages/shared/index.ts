import { createApp } from 'vue'
import { RouterView, createRouter, createWebHistory } from 'vue-router'
import Workspace from './Workspace.vue'

export interface Page {
  path: string
  name: string
  description: string
}

export function mountWorkspace(title: string, pages: Page[]) {
  const router = createRouter({
    history: createWebHistory(),
    routes: [
      { path: '/', redirect: pages[0].path },
      ...pages.map(page => ({
        path: page.path,
        component: Workspace,
        props: { title, pages, page },
      })),
      {
        path: '/:pathMatch(.*)*',
        component: Workspace,
        props: { title, pages, page: { name: '页面不存在', description: '请从导航中选择页面。' } },
      },
    ],
  })

  document.title = title
  createApp(RouterView).use(router).mount('#app')
}
