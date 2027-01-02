import { ref, shallowRef, watch } from 'vue'
import { explain, OrgFailure, orgRequest, orgWaiting, retryNotice, user, writeIdentity } from '../api'
import { useRequest, type Impact, type Page } from './model'

export interface Product {product_id:string; name:string; kind:'IAM_MANAGEMENT'|'BUSINESS_PRODUCT'; catalog_version:number}
export interface Role {id:string; name:string; kind:'CUSTOM'|'BUILTIN'; status:string; revision:number}
export interface Domain {product_id:string; scope_type:Scope; permission_codes:string[]; template_id?:string}
export interface Detail extends Role {domains:Domain[]}
export interface Target {role_id:string; product_id:string}
export interface Grant extends Target {id:string; revision:number; use_node_ids:string[]; assign_node_ids?:string[]}
export const management = '00000000-0000-0000-0000-000000000001'
export const scopes = {TENANT:'全企业',ORG_SUBTREE:'管辖节点及下级',ASSIGNED_STORES:'指定门店',OWN_STORES:'仅所属门店',SELF:'仅本人'}
export type Scope = keyof typeof scopes
export const scopeHelp = {
  TENANT:'覆盖全企业。租户级操作仍需单独授予。',
  ORG_SUBTREE:'未收窄时随管辖节点变化。没有管辖节点时范围为空。',
  ASSIGNED_STORES:'至少指定一家门店，不改变员工归属。',
  OWN_STORES:'未收窄时随直接所属门店变化。没有所属门店时范围为空。',
  SELF:'限本人职责。涉及门店时只取直接所属店与收窄范围的交集。'
}
export async function all<T>(path:string, signal:AbortSignal) {
  const rows:T[] = []
  let cursor = ''
  do {
    const query = new URLSearchParams({limit:'100'})
    if (cursor) query.set('cursor',cursor)
    const {data} = await orgRequest<Page<T>>(path+(path.includes('?')?'&':'?')+query,signal)
    rows.push(...data.items)
    cursor = data.next_cursor || ''
  } while (cursor)
  return rows
}

interface Write {
  path:string; method:'PUT'|'PATCH'|'POST'; body?:object; revision?:number
  preview?:{kind:string; id:string; change:object}
  reference:string[]
}
export function usePolicy(saved:(id:string)=>void, conflict:(reference:string[],notice:string)=>void) {
  const {busy,run} = useRequest()
  const error = ref('')
  const pending = shallowRef<{impact:Impact; cmd:Write}>()
  const recovery = shallowRef<{cmd:Write; identity:ReturnType<typeof writeIdentity>}>()
  function discard() {
    recovery.value=undefined
    error.value=''
  }
  watch(user,()=>{ pending.value=undefined; discard() },{flush:'sync'})
  function fail(e:unknown) { error.value = explain(e) }
  function failed(e:unknown,cmd:Write) {
    if (e instanceof OrgFailure && (e.code==='VERSION_CONFLICT' || e.code==='REQUEST_CONFLICT')) {
      pending.value=undefined
      const reason=e.code==='VERSION_CONFLICT'?'版本已变化':'请求冲突'
      return conflict(cmd.reference,reason+'，请按最新内容重新核对。')
    }
    fail(e)
  }
  function retry() {
    const attempt=recovery.value
    if (!attempt || busy.value || orgWaiting.value) return
    const {identity,cmd}=attempt
    if (!identity.current() || identity.context!==user.value?.context_version) {
      discard()
      error.value='登录或工作区已变化，请重新加载。'
      return
    }
    if (Date.now()>=identity.expires) {
      error.value='回执保留期已过，请核对审计记录。'
      return
    }
    write(cmd,undefined,identity)
  }
  function write(cmd:Write,policy?:number,original?:ReturnType<typeof writeIdentity>) {
    const context=user.value?.context_version
    if (!context) return
    const identity=cmd.revision ? undefined : original ?? writeIdentity(context)
    error.value=''
    const headers:Record<string,string> = {}
    if (cmd.revision) headers['X-Expected-Revision']=String(cmd.revision)
    else if (identity) headers['Idempotency-Key']=identity.key
    if (policy) headers['X-Policy-Revision']=String(policy)
    run(async signal=>{
      const {data} = await orgRequest<{resource_id:string}>(cmd.path,signal,cmd.method,cmd.body,headers)
      signal.throwIfAborted()
      if (!data.resource_id) throw new Error()
      discard()
      saved(data.resource_id)
    },e=>{
      const notice=retryNotice(e,!!original)
      if (identity?.current() && notice) {
        recovery.value={cmd,identity}
        error.value=notice
        return
      }
      discard()
      failed(e,cmd)
    })
  }
  function submit(input:Write) {
    if (busy.value || orgWaiting.value || pending.value || recovery.value) return
    error.value=''
    const cmd:Write=JSON.parse(JSON.stringify(input))
    if (!cmd.preview) return write(cmd)
    run(async signal=>{
      const {data,policy}=await orgRequest<Impact>('preview',signal,'POST',cmd.preview)
      if (policy!==data.policy_revision) throw new Error()
      pending.value={impact:data,cmd}
    },e=>failed(e,cmd))
  }
  function confirm() {
    if (!pending.value || busy.value || orgWaiting.value) return
    const {cmd,impact}=pending.value
    pending.value=undefined
    // 单条授权按对象版本或幂等键提交，不因无关部门同期改动而冲突。
    write(cmd,cmd.preview?.kind.startsWith('GRANT_') ? undefined : impact.policy_revision)
  }
  return {busy,run,error,fail,pending,submit,confirm,recovery,retry,discard}
}
