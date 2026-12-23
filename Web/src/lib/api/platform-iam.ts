import { http } from '@/lib/http'
import type { PageResp } from './types'
import { silentOperationToken } from './silent-operation'

export type DirectoryKind = 'users' | 'roles'
export type Customer = { code: string; name: string; sessionEpoch: string; isSystem: boolean; enabled: boolean }
export type Entry = {
  id: string
  code: string
  name: string
  status: boolean
  editable: boolean
  assignable: boolean
  protected: boolean
  revision: number
  groupId: string | null
  scope?: string
  groupName?: string | null
  keys: string[]
  description: string | null
  email: string | null
  phone: string | null
}
export function roleForDepartment(
  role: Entry,
  department: string | null | undefined,
  tree: import('./dept').DeptResp[] = []
) {
  if (!role.assignable || !department) return false
  if (!role.groupId || role.groupId === department) return true
  function contains(nodes: import('./dept').DeptResp[], included: boolean): boolean {
    return nodes.some(node => {
      if (node.status !== 1) return false
      const covered = included || String(node.id) === role.groupId
      return String(node.id) === department ? covered : contains(node.children ?? [], covered)
    })
  }
  return contains(tree, false)
}

export type Action = 'create' | 'properties' | 'roles' | 'features' | 'password' | 'status' | 'delete'

export function customers(keyword: string, signal: AbortSignal) {
  return http.get<PageResp<Customer>>('/platform/tenants', { query: { keyword, enabled: true, pageSize: 100 }, signal })
}
export function entries(
  code: string,
  kind: DirectoryKind | 'features',
  keyword: string,
  page: number,
  pageSize: number,
  signal: AbortSignal,
  enabled?: boolean
) {
  return http.get<PageResp<Entry>>(`/platform/tenants/${encodeURIComponent(code)}/iam/${kind}`, {
    query: { keyword, page, pageSize, enabled },
    signal
  })
}

/** 分页读取所选客户的授权选项。角色只保留启用且可分配的记录，取消或请求失败时向调用方抛错。 */
export async function platformIamOptions(code: string, kind: 'roles' | 'features', signal: AbortSignal) {
  const items: Entry[] = []
  for (let page = 1; ; page++) {
    const batch = await entries(code, kind, '', page, 100, signal)
    items.push(...batch.list)
    if (!batch.list.length || page * 100 >= batch.total) break
  }
  return kind === 'roles' ? items.filter(row => row.assignable && row.status) : items
}

export async function changeEntry(
  customer: Customer,
  kind: DirectoryKind,
  row: Pick<Entry, 'id' | 'revision'> | null,
  action: Action | 'import',
  change: Record<string, unknown>,
  reason: string,
  session: string,
  signal: AbortSignal
) {
  const id = row?.id ?? 'new'
  const opToken = await silentOperationToken(
    `platform.iam.edit:${customer.code.toLowerCase()}:${kind}:${id}:${action}`,
    session,
    signal
  )
  return http.post(
    `/platform/tenants/${encodeURIComponent(customer.code)}/iam/${kind}/${encodeURIComponent(id)}`,
    { change, revision: row?.revision, reason, sessionEpoch: customer.sessionEpoch, opToken },
    { signal }
  )
}
