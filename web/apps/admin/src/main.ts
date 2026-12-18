import { mountWorkspace } from '@iam/shared'
import { pages } from './pages'

const title = import.meta.env.VITE_ADMIN_TITLE || '公共管理平台'
mountWorkspace(title, pages)
