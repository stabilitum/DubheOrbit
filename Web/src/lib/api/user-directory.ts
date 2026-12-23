import { getSessionId } from '@/lib/auth-session'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { silentOperationToken } from './silent-operation'
import { http } from '@/lib/http'

import type { PageResp } from './types'

export const memberScopes = [
  { value: 'SELF', label: '本人负责或协管' },
  { value: 'DEPT', label: '本部门' },
  { value: 'DEPT_SUBTREE', label: '本部门及下级' }
] as const

export type MemberScope = (typeof memberScopes)[number]['value']

export interface DirectoryUser {
  defaultScope: MemberScope | null
  canChangeScope?: boolean
  id: string
  username: string
  status: boolean
  nickname: string | null
  email: string | null
  phone: string | null
  groupId: string | null
  createdAt?: number | null
  updatedAt?: number | null
  editable?: boolean
  canAssignRoles?: boolean
  canDelete?: boolean
  canResetPassword?: boolean
  roleNames?: string[]
  groups: string[]
  canReadDetail: boolean
}

type DirectoryUserDetail = Omit<DirectoryUser, 'canReadDetail'> & {
  roleAssignment: { groupId: string; roles: GrantChoice[] } | null
  canResetPassword: boolean
  canDelete: boolean
  editable: boolean
  canChangeStatus: boolean
  email: string | null
  phone: string | null
  createdAt: number
}

export function listDirectoryUsers(
  query: { keyword: string; groupId?: string; status?: boolean; page: number; pageSize: number },
  signal: AbortSignal
) {
  return http.get<PageResp<DirectoryUser>>('/usage/users', { query, signal })
}

export function getDirectoryUser(id: string, signal: AbortSignal) {
  return http.get<DirectoryUserDetail>(`/usage/users/${encodeURIComponent(id)}`, { signal })
}

export async function setDirectoryUserStatus(id: string, status: boolean, session: string) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserStatusUpdate, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return http.patch<boolean>(`/usage/users/${encodeURIComponent(id)}/status`, { status, opToken })
}

export async function resetDirectoryPassword(id: string, newPassword: string, session: string) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserPasswordReset, session)
  return http.post(`/usage/users/${encodeURIComponent(id)}/reset-password`, { newPassword, opToken })
}

export async function deleteDirectoryUser(id: string, session: string) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserDelete, session)
  return http.del(`/usage/users/${encodeURIComponent(id)}`, { body: { opToken } })
}

export async function assignDirectoryRoles(
  id: string,
  session: string,
  groupId: string,
  before: string[],
  after: string[],
  profile?: { before: Contacts; after: Contacts }
) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserWrite, session)
  return http.patch(`/usage/users/${encodeURIComponent(id)}/properties`, { groupId, before, after, profile, opToken })
}

type Contacts = { email: string; phone: string; nickname?: string }

export async function saveDirectoryUserContacts(id: string, before: Contacts, after: Contacts, session: string) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return http.patch<boolean>(`/usage/users/${encodeURIComponent(id)}/properties`, { before, after, opToken })
}

export async function setMemberScope(
  id: string,
  previousScope: MemberScope,
  defaultScope: MemberScope,
  session: string
) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return http.patch<boolean>(`/usage/users/${encodeURIComponent(id)}/properties`, {
    previousScope,
    defaultScope,
    opToken
  })
}

export interface GrantChoice {
  id: string
  name: string
  kind: 'group' | 'role'
  parentId?: string | null
  scope?: string
  groupName?: string
  builtin?: boolean
}
export type ChoiceKind = 'group' | 'role'
export function userCreationChoices(
  kind: ChoiceKind,
  groupId: string | undefined,
  keyword: string,
  page: number,
  signal: AbortSignal
) {
  return http.get<{ list: GrantChoice[]; more: boolean }>('/usage/user-creation', {
    query: { kind, groupId, keyword, page },
    signal
  })
}

export async function createDirectoryUser(
  input: {
    username: string
    nickname?: string
    password: string
    email: string
    phone: string
    groupId: string
    enabled: boolean
    roleIds: string[]
  },
  session: string
) {
  const opToken = await silentOperationToken(OpTokenScopes.usageUserWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return http.post<{ id: string }>('/usage/user-creation', { ...input, opToken })
}
