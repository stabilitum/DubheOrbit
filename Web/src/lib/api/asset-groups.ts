import { OpTokenScopes } from '@/security/op-token-scopes'
import { z } from 'zod'

import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { silentOperationToken } from './silent-operation'

const group = z.object({
  name: z.string(),
  groupId: z.uuid(),
  groupName: z.string(),
  isDefault: z.boolean(),
  parentGroupId: z.uuid().nullable(),
  departmentPath: z.string(),
  departmentId: z.string(),
  cidrs: z.array(z.string()),
  autoAssign: z.boolean(),
  description: z.string()
})
export type AssetGroup = z.infer<typeof group>

export function isDefaultDeviceGroup(name: string) {
  return name === 'DEFAULT' || name.startsWith('DEFAULT.')
}

/** 默认分组在设备归属部门确定后解析。 */
export function deviceGroupChoices(groups: readonly AssetGroup[]) {
  const crossDepartment = new Set(groups.map(item => item.departmentId)).size > 1
  return [
    { value: 'DEFAULT', label: '归属部门默认分组' },
    ...groups
      .filter(g => !g.isDefault)
      .map(g => ({
        value: g.groupId,
        label: crossDepartment ? `${g.departmentPath} / ${g.groupName}` : g.groupName
      }))
  ]
}
export type GroupPatch = Partial<
  Pick<AssetGroup, 'departmentId' | 'parentGroupId' | 'cidrs' | 'autoAssign' | 'description'>
> & {
  target?: string
  add?: string[]
  remove?: string[]
}
export type GroupAction = 'create' | 'update' | 'delete'
const endpoint = '/my-assets/groups'
const cidr = z.union([z.cidrv4(), z.cidrv6()])
export function appendCidrs(values: string[], input: string) {
  const additions = input.split(/[,，\s]+/u).filter(Boolean)
  if (additions.some(item => !cidr.safeParse(item).success)) throw new Error('请输入有效的 IPv4 或 IPv6 CIDR 网段')
  const next = [...new Set([...values, ...additions])]
  if (next.length > 40) throw new Error('每个分组最多 40 个网段')
  return next
}
export function batchGroupPatch(add: string[], remove: string[], description: string, auto: string): GroupPatch {
  if (add.some(item => remove.includes(item))) throw new Error('同一网段不能同时加入和移除')
  const patch: GroupPatch = {}
  if (add.length) patch.add = add
  if (remove.length) patch.remove = remove
  if (description.trim()) patch.description = description.trim()
  if (auto === 'yes' || auto === 'no') patch.autoAssign = auto === 'yes'
  if (!Object.keys(patch).length) throw new Error('请填写至少一项要修改的属性')
  return patch
}
export async function listAssetGroups(signal: AbortSignal) {
  return z.array(group).parse(await http.get(endpoint, { signal }))
}
export async function writeAssetGroup(action: GroupAction, name: string, patch: GroupPatch, session: string | null) {
  if (action === 'delete' && isDefaultDeviceGroup(name)) throw new Error('默认分组不可删除')
  const opToken = await silentOperationToken(OpTokenScopes.assetsGroupWrite, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  if (
    (await http.post<boolean>(
      endpoint,
      { action, ...(action === 'create' ? { name } : { groupId: name }), ...patch, opToken },
      { silent: true }
    )) !== true
  )
    throw new Error('分组操作未成功')
}
