import { silentOperationToken } from './silent-operation'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { DeviceMethod, ProbeConfig } from './platforms'
import { http } from '@/lib/http'

export interface InventoryDevice {
  id: string
  name: string
  type: string
  status: string
  address: string
  ip: string
  departmentId: string
  ownershipVersion: number
  groupId: string
  groupName: string
  nodeName: string
  protocol: string
  description: string
  ownerId: string | null
  probeConfig: ProbeConfig
  editRevision: string
  authType: string
  credentialId: string
  nodeId: string
  sshHostKeyLine: string
  sshHostKeyFingerprint: string
  rdpValidateCertificate: boolean
  layout: { methods: DeviceMethod[]; accounts: string[] } | null
}

export interface AssetRuleChange {
  targetKind: 'device' | 'group' | 'department'
  target: string
  userId: string
  action: 'read' | 'connect' | 'manage'
  remove: boolean
  reason: string
}

export async function changeAssetRule(session: string | null, effect: 'allow' | 'deny', change: AssetRuleChange) {
  const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceUpdate, session)
  return http.put<boolean>(effect === 'allow' ? '/my-assets/grants' : '/my-assets/denials', { ...change, opToken })
}

const selfGrantPolicyPath = '/my-assets/self-grant-policy'

export function readSelfGrantPolicy(signal: AbortSignal) {
  return http.get<boolean>(selfGrantPolicyPath, { signal })
}

export async function setSelfGrantPolicy(session: string | null, expected: boolean, enabled: boolean) {
  const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceUpdate, session)
  return http.put<boolean>(selfGrantPolicyPath, { expected, enabled, opToken })
}

export async function revokeCreatorGrant(session: string | null, deviceId: string, reason: string) {
  const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceUpdate, session)
  return http.post<boolean>(`/my-assets/devices/${encodeURIComponent(deviceId)}/creator-grant/revoke`, {
    reason,
    opToken
  })
}

export async function listDevices(
  query: { keyword: string; status: string; page: number; pageSize: number },
  signal: AbortSignal
) {
  const {
    items: list,
    total,
    canBatchDelete
  } = await http.get<{ items: InventoryDevice[]; total: number; canBatchDelete: boolean }>('/my-assets/devices', {
    query,
    signal
  })
  return { list, total, canBatchDelete }
}

export async function batchDevices(session: string | null, ids: string[], groupName?: string) {
  const action = groupName === undefined ? 'delete' : 'group'
  if (!ids.length || ids.length > 500 || (action === 'group' && !groupName?.trim()))
    throw new Error('请选择 1 至 500 台设备及有效的目标分组')
  const opToken = await silentOperationToken(
    action === 'group' ? OpTokenScopes.assetsDeviceUpdate : OpTokenScopes.assetsDeviceBatchDelete,
    session
  )
  const result = await http.post<{ success: number; fail: number }>(
    '/my-assets/devices/batch',
    { ids, action, groupId: groupName, opToken },
    { silent: true }
  )
  if (result.success !== ids.length || result.fail !== 0) throw new Error('操作数量不一致，请刷新设备列表核对')
}
