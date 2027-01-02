import { createApp } from 'vue'
import Delegate from '../../admin/src/org/Delegate.vue'
import '../../admin/src/tokens.css'
import '../../admin/src/admin.css'
import '../../admin/src/org/org.css'

document.title = '受委派工作区 · 青楚'
createApp(Delegate).mount('#app')
