import { ref, shallowRef } from 'vue'
import { explain, OrgFailure, orgRequest, orgWaiting } from '../api'
import { useRequest, type Impact, type Page, type OrgNode } from './model'

interface Command {
  path:string
  method:'PATCH'|'POST'|'PUT'
  change:object
  preview?:'NODE'|'AFFILIATIONS'
  revision?:number
  creation?:{ key:string; started:number; query:string }
  reference:string[]
}
interface Receipt { resource_id:string; revision:number }

// 预览与提交共用同一个不可编辑的命令快照。回读从不调用提交。
export function useChange<T>(id:string, read:(signal:AbortSignal)=>Promise<{data:T; policy:number}>,
                             reset:(data:T,comparing:boolean)=>'editable'|'readonly'|'incomplete',
                             close:(message:string)=>void, saved:(receipt:Receipt)=>void) {
  const { busy, run } = useRequest()
  const current = shallowRef<T>()
  const error = ref('')
  const reference = ref<string[]>([])
  const preview = shallowRef<{impact:Impact; command:Command}>()
  const editable = ref(false)
  const recovery = shallowRef<{command:Command; notice:string; matches?:Page<OrgNode>}>()
  let baseline = 0

  function reload(comparison?:string[], notice='') {
    recovery.value = undefined
    current.value = undefined
    baseline = 0
    editable.value = false
    preview.value = undefined
    error.value = notice
    reference.value = []
    run(async signal => {
      const {data,policy} = await read(signal)
      signal.throwIfAborted()
      const state = reset(data,!!comparison)
      if (comparison && state === 'readonly') return close('目标已失效或只读，原输入已清除。')
      current.value = data
      if (state === 'editable') {
        editable.value = true
        baseline = policy
        reference.value = comparison ?? []
      }
    }, e => {
      if (denied(e)) close(notice + '目标已不可用，请刷新列表。')
      else error.value = notice + explain(e)
    })
  }
  function denied(e:unknown) { return e instanceof OrgFailure && [401,403,404].includes(e.status) }
  function conflict(cmd:Command) {
    reload(cmd.reference,'版本已变化，请按最新内容重新核对。')
  }
  function submit(cmd:Command) {
    if (orgWaiting.value || busy.value || !editable.value || !baseline || preview.value) return
    if (!cmd.preview) return write(cmd)
    error.value = ''
    run(async signal => {
      const {data, policy} = await orgRequest<Impact>('preview',signal,'POST',
        {kind:cmd.preview,id,change:cmd.change})
      signal.throwIfAborted()
      if (policy !== baseline || data.policy_revision !== baseline) return conflict(cmd)
      preview.value = { impact:data, command:cmd }
    }, e => failed(e,cmd,false))
  }
  function confirm() {
    const pending = preview.value
    if (!orgWaiting.value && !busy.value && editable.value && pending && pending.impact.policy_revision === baseline) {
      preview.value = undefined
      write(pending.command)
    }
  }
  // 创建的回执可能在事务提交后丢失。只读核对原父分支，不把同名结果当成成功凭证。
  function inspectCreation() {
    const pending = recovery.value
    if (!pending?.command.creation || orgWaiting.value) return
    error.value = ''
    recovery.value = {...pending,matches:undefined}
    const query = pending.command.creation.query
    run(async signal => {
      const {data} = await orgRequest<Page<OrgNode>>('nodes?' + query,signal)
      signal.throwIfAborted()
      recovery.value = {...pending,matches:data}
    }, e => {
      if (denied(e)) close(pending.notice + '目标已不可用。')
      else error.value = explain(e)
    })
  }
  function retryCreation() {
    const pending = recovery.value
    if (!pending?.matches || !pending.command.creation || busy.value || orgWaiting.value) return
    if (Date.now() - pending.command.creation.started >= 24 * 60 * 60 * 1000) {
      error.value = '回执保留期已过，请核对审计记录。'
      return
    }
    write(pending.command)
  }
  function write(cmd:Command) {
    error.value = ''
    const headers:Record<string,string> = {}
    if (cmd.creation) headers['Idempotency-Key'] = cmd.creation.key
    if (cmd.method === 'PATCH') headers['X-Expected-Revision'] = String(cmd.revision)
    if (cmd.preview) headers['X-Policy-Revision'] = String(baseline)
    run(async signal => {
      const {data} = await orgRequest<Receipt>(cmd.path,signal,cmd.method,cmd.change,headers)
      signal.throwIfAborted()
      if (!data.resource_id || (cmd.method !== 'POST' && data.resource_id !== id)) throw new Error()
      saved(data)
    }, e => failed(e,cmd,true))
  }
  function failed(e:unknown, cmd:Command, writing:boolean) {
    if (denied(e)) return close('目标不可用或无权操作，请刷新列表。')
    if (e instanceof OrgFailure && e.code === 'VERSION_CONFLICT') return conflict(cmd)
    if (e instanceof OrgFailure && e.code === 'REQUEST_CONFLICT') {
      reload(undefined,'请求冲突，请核对最新状态及门店编码。')
      return
    }
    if (e instanceof OrgFailure && (e.status === 429 || e.status === 503)) {
      error.value = e.message
      return
    }
    if (writing && (!(e instanceof OrgFailure) || e.status >= 500)) {
      const request = e instanceof OrgFailure && e.requestId ? ' 请求编号 ' + e.requestId : ''
      const notice = '操作结果未确认，请先核实最新状态。' + request
      if (cmd.creation) {
        editable.value = false
        recovery.value = {command:cmd, notice}
        inspectCreation()
      } else reload(undefined,notice)
      return
    }
    error.value = explain(e)
  }
  reload()
  return { current, editable, busy, error, reference, preview, reload, submit, confirm,
    recovery, inspectCreation, retryCreation }
}
