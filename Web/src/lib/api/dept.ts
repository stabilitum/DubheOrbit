import { queryOptions } from '@tanstack/react-query'
import { silentOperationToken } from './silent-operation'
import { getSessionId } from '@/lib/auth-session'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { PageResp } from './types'
import { http } from '@/lib/http'

/** 部门树的表格模型；数据来自 ADMS 的授权部门子树。 */
export interface DeptResp {
  id: string | number
  parentId: string | number | null
  name: string
  status: 1 | 2
  sort: number
  code?: string
  memberCount?: number
  roleCount?: number
  deletable?: boolean
  editable?: boolean
  canCreateChild?: boolean
  canReadDetail?: boolean
  canReadMembers?: boolean
  isSystem: boolean
  description: string | null
  superAdmin?: string | null
  createUserString?: string | null
  createTime?: string | null
  updateUserString?: string | null
  updateTime?: string | null
  children?: DeptResp[]
}

/** One flattened department, tagged with its depth for indented display. */
export interface DeptOption {
  id: string | number
  name: string
  depth: number
}

/** Query parameters for `GET /system/dept/tree`. */
export interface DeptQuery {
  description?: string
  status?: number
}

interface DepartmentNode {
  createdAt?: number | null
  createdByUsername?: string | null
  superAdmin?: string | null
  id: string
  name: string
  code: string
  parentId: string
  status: boolean
  sortOrder: number
  remark: string
  deletable: boolean
  editable: boolean
  canCreateChild: boolean
  canReadDetail: boolean
  canReadMembers: boolean
  systemBuiltin: boolean
  memberCount: number
  roleCount: number
  children: DepartmentNode[]
}

function asDept(node: DepartmentNode): DeptResp {
  return {
    createTime: node.createdAt != null ? new Date(node.createdAt).toLocaleString() : null,
    createUserString: node.createdByUsername,
    superAdmin: node.superAdmin,
    id: node.id,
    parentId: node.parentId || null,
    name: node.name,
    code: node.code,
    status: node.status ? 1 : 2,
    sort: node.sortOrder,
    description: node.remark,
    editable: node.editable,
    deletable: node.deletable,
    canCreateChild: node.canCreateChild,
    canReadDetail: node.canReadDetail,
    canReadMembers: node.canReadMembers,
    isSystem: node.systemBuiltin,
    memberCount: node.memberCount,
    roleCount: node.roleCount,
    children: node.children.map(asDept)
  }
}

export async function getDeptTree(_query?: DeptQuery, signal?: AbortSignal) {
  return (await http.get<DepartmentNode[]>('/usage/user-groups/tree', { signal })).map(asDept)
}

/** 读取显式平台权限允许的目标组织结构，不更改当前会话身份。 */
export async function getPlatformDepartmentTree(code: string, signal?: AbortSignal) {
  return (
    await http.get<DepartmentNode[]>(`/platform/tenants/${encodeURIComponent(code)}/departments`, { signal })
  ).map(asDept)
}

/** 两个组织目录共用会话和租户缓存；已关闭的目录再次打开时须重读失效数据。 */
export function platformDepartmentQuery(session: string | null, code: string) {
  return queryOptions({
    queryKey: ['platform', session, 'department-tree', code] as const,
    queryFn: ({ signal }) => getPlatformDepartmentTree(code, signal),
    refetchOnMount: true
  })
}

export async function getDept(id: string | number, signal?: AbortSignal) {
  return asDept(await http.get<DepartmentNode>(`/usage/user-groups/${encodeURIComponent(id)}`, { signal }))
}

export interface DeptMember {
  id: string
  username: string
  status: boolean
  canReadDetail: boolean
  primaryGroup: boolean
}

export function getDeptMembers(
  id: string | number,
  query: { page: number; pageSize: number; keyword: string; status?: boolean },
  signal?: AbortSignal,
  platformTenant?: string
) {
  if (platformTenant !== undefined) {
    const { status, ...filters } = query
    return http.get<PageResp<DeptMember>>(
      '/platform/tenants/' + encodeURIComponent(platformTenant) + '/departments/' + encodeURIComponent(id) + '/members',
      { query: { ...filters, enabled: status }, signal }
    )
  }
  return http.get<PageResp<DeptMember>>(`/usage/user-groups/${encodeURIComponent(id)}/members`, { query, signal })
}

export async function createDepartmentChild(
  parentId: string | number,
  body: {
    name: string
    code: string
    remark: string
    sortOrder: number
    status: boolean
  },
  session: string | null
) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserGroupWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return http.post<{ id: string }>(`/usage/user-groups/${encodeURIComponent(parentId)}/children`, { ...body, opToken })
}

export type DepartmentProperties = { name: string; sortOrder: number; remark: string; status: boolean }

export async function saveDepartmentProperties(
  id: DeptResp['id'],
  before: DepartmentProperties,
  after: DepartmentProperties,
  session: string | null
) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserGroupWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return http.patch<boolean>(`/usage/user-groups/${encodeURIComponent(id)}/properties`, { before, after, opToken })
}

export async function deleteDept(id: DeptResp['id'], session: string | null) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserGroupDelete, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  return http.del<{ message: string }>(`/usage/user-groups/${encodeURIComponent(id)}`, { body: { opToken } })
}

/** Flattens the tree in display order, parents before their children. */
export function flattenDepts(nodes: DeptResp[], depth = 0): DeptOption[] {
  return nodes.flatMap(node => [
    { id: node.id, name: node.name, depth },
    ...flattenDepts(node.children ?? [], depth + 1)
  ])
}

export { deptKeys } from '@/lib/query-keys'
