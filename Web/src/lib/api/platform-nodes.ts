import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { silentOperationToken } from './silent-operation'

export const nodeTypes = { physical: '物理节点', virtual: '虚拟节点', backup: '备份节点' } as const
export type NodeType = keyof typeof nodeTypes
export interface NodeProperties {
  name: string
  type: NodeType
  host: string
  port: number
  location: string
  description: string
  useRelay: boolean
  relayNodeId: string
}
export interface PlatformNode extends NodeProperties {
  id: string
  status: string
  cpuUsage: number
  memUsage: number
  uptime: number
  lastHeartbeat: string
}
const path = '/my-assets/nodes'
export const listNodes = (signal: AbortSignal) => http.get<PlatformNode[]>(path, { signal })
export async function changeNode(
  session: string | null,
  change:
    | { kind: 'create'; data: NodeProperties }
    | { kind: 'update'; id: string; data: NodeProperties | Partial<Pick<NodeProperties, 'location' | 'description'>> }
    | { kind: 'delete'; id: string },
  signal?: AbortSignal
) {
  signal?.throwIfAborted()
  const scope = {
    create: OpTokenScopes.assetsNodeCreate,
    update: OpTokenScopes.assetsNodeUpdate,
    delete: OpTokenScopes.assetsNodeDelete
  }[change.kind]
  const opToken = await silentOperationToken(scope, session)
  signal?.throwIfAborted()
  if (!session || getSessionId() !== session) throw new Error('登录身份已变更')
  const options = { silent: true, skipAuthRefresh: true, signal }
  if (change.kind === 'create') return http.post(path, { ...change.data, opToken }, options)
  const target = `${path}/${encodeURIComponent(change.id)}`
  if (change.kind === 'update') return http.put(target, { ...change.data, opToken }, options)
  return http.del(target, { ...options, body: { opToken } })
}
