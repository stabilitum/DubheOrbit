import type { InventoryDevice } from './inventory'
import { silentOperationToken } from './silent-operation'
import { getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'

const endpoint = '/my-assets/department-transfers'
export type TransferTarget = Pick<InventoryDevice, 'id' | 'name' | 'departmentId' | 'ownershipVersion'>
export type ReviewSlot = 'manager' | 'admin'
export type TransferTicket = {
  id: string
  targetDepartmentId: string
  ownerId: string
  requesterId: string
  reason: string
  state: 'pending' | 'executed' | 'rejected'
  adminRequired: boolean
  managerApproval: string | null
  adminApproval: string | null
  createdAt: string
  devices: { deviceId: string; sourceDepartmentId: string; ownershipVersion: number }[]
}

export async function transferOptions(signal: AbortSignal) {
  const [departments, owners] = await Promise.all([
    http.get<{ id: string; name: string }[]>('/my-assets/device-departments', { signal, silent: true }),
    http.get<{ id: string; username: string; departments: string[] }[]>('/my-assets/device-owners', {
      signal,
      silent: true
    })
  ])
  return { departments, owners }
}

export function listTransfers(after: string | undefined, limit: number, signal: AbortSignal) {
  return http.get<TransferTicket[]>(endpoint, { query: { after, limit }, signal, silent: true })
}

export async function requestTransfer(
  session: string | null,
  targets: TransferTarget[],
  targetDepartmentId: string,
  ownerId: string,
  reason: string
) {
  if (
    !targets.length ||
    targets.length > 100 ||
    targets.some(
      t => !Number.isSafeInteger(t.ownershipVersion) || t.ownershipVersion < 1 || t.departmentId === targetDepartmentId
    ) ||
    new Set(targets.map(t => t.id)).size !== targets.length
  ) {
    throw new Error('请选择 1 至 100 台归属版本有效的设备及不同的目标部门')
  }
  if (!ownerId || !targetDepartmentId || !reason.trim()) throw new Error('请填写接收部门、接收人和转移原因')
  const signal = getSessionSignal()
  const opToken = await silentOperationToken('asset.transfer.request', session, signal)
  const devices = targets.map(t => ({ deviceId: t.id, ownershipVersion: t.ownershipVersion }))
  return http.post<string>(
    endpoint,
    { targetDepartmentId, ownerId, reason: reason.trim(), devices, opToken },
    { signal, silent: true }
  )
}

export async function reviewTransfer(
  session: string | null,
  id: string,
  slot: ReviewSlot,
  approve: boolean,
  reason: string
) {
  if (!reason.trim()) throw new Error('请填写审批意见')
  const signal = getSessionSignal()
  const opToken = await silentOperationToken(`asset.transfer.review:${id}:${slot}:${approve}`, session, signal)
  return http.post<string>(
    `${endpoint}/${encodeURIComponent(id)}/review`,
    { slot, approve, reason: reason.trim(), opToken },
    { signal, silent: true }
  )
}

export async function executeTransfer(session: string | null, id: string) {
  const signal = getSessionSignal()
  const opToken = await silentOperationToken(`asset.transfer.execute:${id}`, session, signal)
  return http.post<number>(`${endpoint}/${encodeURIComponent(id)}/execute`, { opToken }, { signal, silent: true })
}

export function reviewSlots(
  ticket: TransferTicket,
  actor: string,
  department: string | undefined,
  roles: string[]
): ReviewSlot[] {
  if (
    ticket.state !== 'pending' ||
    !actor ||
    [ticket.requesterId, ticket.managerApproval, ticket.adminApproval].includes(actor)
  ) {
    return []
  }
  const slots: ReviewSlot[] = []
  if (roles.includes('dept.manager') && department === ticket.targetDepartmentId && !ticket.managerApproval)
    slots.push('manager')
  if (roles.includes('tenant.admin') && ticket.adminRequired && !ticket.adminApproval) slots.push('admin')
  return slots
}
