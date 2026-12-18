import { mountWorkspace } from '@iam/shared'
import { pages } from './pages'

const title = import.meta.env.VITE_PORTAL_TITLE || '统一认证门户'
mountWorkspace(title, pages)
