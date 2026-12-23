import { http } from '@/lib/http'
import { getSessionId } from '@/lib/auth-session'
import { changeEntry, type Customer } from './platform-iam'
import { assignDirectoryRoles } from './user-directory'
import type { PageResp } from './types'

export interface MemberScope {
  session: string
  customer?: Customer
  role: { id: string; name: string }
}

export interface Member {
  id: string
  username: string
  nickname: string
  deptName: string
  groupId: string
  keys: string[]
  status: 1 | 2
  revision: number
  assigned: boolean
  editable: boolean
}

export function memberKey({ session, customer, role }: MemberScope) {
  return ['role-members', session, customer?.code, customer?.sessionEpoch, role.id]
}

export function listMembers(
  scope: MemberScope,
  query: { page: number; pageSize: number; keyword: string; groupId?: string; candidates?: boolean },
  signal: AbortSignal
) {
  const path = scope.customer
    ? `/platform/tenants/${encodeURIComponent(scope.customer.code)}/iam/users`
    : '/usage/users'
  return http.get<PageResp<Member>>(path, { query: { ...query, roleId: scope.role.id }, signal })
}

/** 每个账号按其读取版本独立提交。中断时报告已成功数量，调用方重新读取后可继续。 */
export async function changeMembers(scope: MemberScope, members: Member[], add: boolean, reason: string) {
  let completed = 0
  for (const member of members) {
    try {
      if (getSessionId() !== scope.session || !member.editable) throw new Error('账号或授权已变化')
      const keys = add ? [...new Set([...member.keys, scope.role.id])] : member.keys.filter(k => k !== scope.role.id)
      if (scope.customer) {
        await changeEntry(
          scope.customer,
          'users',
          member,
          'roles',
          { type: 'roles', keys },
          reason,
          scope.session,
          new AbortController().signal
        )
      } else {
        await assignDirectoryRoles(member.id, scope.session, member.groupId, member.keys, keys)
      }
      completed++
    } catch (error) {
      throw new Error(`已完成 ${completed}/${members.length}，用户「${member.username}」处理失败。请刷新后重选。`, {
        cause: error
      })
    }
  }
}
