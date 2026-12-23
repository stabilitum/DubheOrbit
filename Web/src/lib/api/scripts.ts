import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { silentOperationToken } from './silent-operation'

export interface Binding {
  eventType: string
  handlerFunction: string
  enabled: boolean
}
export interface ScriptForm {
  id?: string
  name: string
  sourceText: string
  capabilities: string[]
  eventBindings: Binding[]
  enabled: boolean
  instructionBudgetPerRun: number
  timeoutSeconds: number
  maxMemoryMb: number
}
export interface ScriptRow extends ScriptForm {
  id: string
  sandboxTableName: string
  createdBy: string
  updatedAt: number
}
export interface ScriptAudit {
  id: number
  runId: string
  eventType: string
  action: string
  status: string
  target?: string
  detail?: string
  executedAt: number
}
export interface TestResult {
  ok: boolean
  logs: string[]
  notifies: string[]
  dbWrites: string[]
  instructionsUsed: number
  error?: string
}
const path = '/idcl/scripts'
export const listScripts = (signal: AbortSignal) => http.get<ScriptRow[]>(path, { signal })
export const getScript = (id: string, signal: AbortSignal) =>
  http.get<ScriptRow>(`${path}/${encodeURIComponent(id)}`, { signal })
export const listAudits = (id: string, signal: AbortSignal) =>
  http.get<ScriptAudit[]>(`${path}/${encodeURIComponent(id)}/audits`, { signal })
async function authorization(
  session: string,
  scope: (typeof OpTokenScopes)['idclScriptWrite' | 'idclScriptDelete' | 'idclScriptTest']
) {
  const opToken = await silentOperationToken(scope, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  return opToken
}
const options = { silent: true, skipAuthRefresh: true }
export async function saveScript(session: string, data: ScriptForm | { id: string; enabled: boolean }) {
  const opToken = await authorization(session, OpTokenScopes.idclScriptWrite)
  return http.post<ScriptRow>(path, { ...data, opToken }, options)
}
export async function deleteScript(session: string, id: string) {
  const opToken = await authorization(session, OpTokenScopes.idclScriptDelete)
  return http.del(`${path}/${encodeURIComponent(id)}`, { ...options, body: { opToken } })
}
export async function testScript(
  session: string,
  data: Pick<ScriptForm, 'capabilities' | 'sourceText'> & { handlerFunction: string; eventJson: unknown }
) {
  const opToken = await authorization(session, OpTokenScopes.idclScriptTest)
  return http.post<TestResult>(`${path}/test`, { ...data, opToken }, options)
}

export interface ScriptRun {
  runId: string
  scriptId: string
  name: string
  event: string
  startedAt: number
  finishedAt: number | null
  status: keyof typeof runStates
}
export const runStates = {
  running: '运行中',
  revoked: '授权已撤销',
  success: '成功',
  failed: '失败',
  timeout: '超时'
} as const
export function listRuns(
  query: {
    page: number
    size: number
    scriptId?: string
    keyword?: string
    status?: string
    start?: number
    end?: number
  },
  signal: AbortSignal
) {
  return http.get<{ list: ScriptRun[]; total: number }>('/idcl/runs', { query, signal })
}

export interface EventTask {
  bindingId: string
  scriptId: string
  name: string
  event: string
  handler: string
  scriptEnabled: boolean
  nextRunAt: number | null
  bindingEnabled: boolean
}
export function listEventTasks(
  query: { page: number; size: number; keyword?: string; event?: string; enabled?: boolean },
  signal: AbortSignal
) {
  return http.get<{ list: EventTask[]; total: number }>('/idcl/bindings', { query, signal })
}
