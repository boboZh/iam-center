import { onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import { explain, OrgFailure, orgRequest, user } from '../api'

export const kinds = { HQ:'总部', REGION:'大区', AREA:'片区', DEPARTMENT:'部门', STORE:'门店' }
export const stages = { PREPARING:'筹备期', RAMP_UP:'爬坡期', REGULAR:'正常运营期' }
export const states = { ACTIVE:'启用', DISABLED:'停用', ARCHIVED:'归档' }
export interface OrgNode {
  id:string; name:string; kind:keyof typeof kinds; parent_id?:string; revision:number
  status:keyof typeof states; effective_status:keyof typeof states
  ancestor_path?:{id:string; name:string}[]
  store_code?:string; lifecycle_stage?:keyof typeof stages
  address?:string|null; planned_opening_date?:string|null; actual_opening_date?:string|null
}
export const label = (n:OrgNode) => n.name + (n.store_code ? ' · ' + n.store_code : '')
export const trail = (n:OrgNode) => n.ancestor_path?.map(p => p.name).join(' / ')
export const active = (n:OrgNode) => n.status === 'ACTIVE' && n.effective_status === 'ACTIVE'
export interface Impact {
  policy_revision:number; affected_members:number; affected_stores:number; requires_relogin:boolean
  affected_samples:{membership_id:string; display_name:string; role_ids:string[]}[]
}
export interface Page<T> { items:T[]; next_cursor?:string }

// 每个视图实例仅接受最后一轮读取。切页、目标切换以及卸载都使旧请求失效。
export function useRequest() {
  let controller:AbortController | undefined
  const busy = ref(false)
  function stop() { controller?.abort(); busy.value = false }
  onBeforeUnmount(stop)
  watch(user, stop, {flush:'sync'})
  async function run(task:(signal:AbortSignal)=>Promise<void>, failed:(error:unknown)=>void) {
    stop()
    controller = new AbortController()
    const {signal} = controller
    busy.value = true
    try { await task(signal) }
    catch (e) { if (!signal.aborted) failed(e) }
    finally { if (!signal.aborted) busy.value = false }
  }
  return { busy, run }
}

export function usePage<T>(url:()=>string, onPage?:(page:Page<T>, rows:T[])=>void) {
  const rows = shallowRef<T[]>([])
  const next = ref('')
  const error = ref('')
  const {busy, run} = useRequest()
  function load(more=false) {
    const cursor = more ? next.value : ''
    if (!cursor) rows.value = []
    next.value = error.value = ''
    const path = url()
    run(async signal => {
      const {data} = await orgRequest<Page<T>>(path + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''),signal)
      signal.throwIfAborted()
      rows.value = [...rows.value, ...data.items]
      next.value = data.next_cursor ?? ''
      onPage?.(data,rows.value)
    }, e => {
      if (cursor && e instanceof OrgFailure && e.code === 'CURSOR_STALE') load()
      else error.value = explain(e)
    })
  }
  watch(url, () => load(), {immediate:true,flush:'sync'})
  return { rows, next, busy, error, load }
}
