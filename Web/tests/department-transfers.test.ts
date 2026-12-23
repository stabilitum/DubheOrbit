import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  executeTransfer,
  requestTransfer,
  reviewSlots,
  reviewTransfer,
  type TransferTicket
} from '@/lib/api/department-transfers'

const state = vi.hoisted(() => ({ session: 'a', signal: new AbortController().signal, post: vi.fn() }))
vi.mock('@/lib/auth-session', () => ({ getSessionId: () => state.session, getSessionSignal: () => state.signal }))
vi.mock('@/lib/http', () => ({ http: { post: state.post } }))
const target = { id: 'device-1', name: '设备', ownershipVersion: 12, departmentId: 'source' }
const ticket: TransferTicket = {
  id: 'transfer-1',
  requesterId: 'original',
  targetDepartmentId: 'dest',
  ownerId: 'recipient',
  reason: '调拨',
  state: 'pending',
  adminRequired: true,
  adminApproval: null,
  managerApproval: null,
  createdAt: '',
  devices: []
}
beforeEach(() => {
  state.session = 'a'
  state.post.mockReset()
})

describe('部门转移工单', () => {
  it('批量申请绑定所选时的每台设备版本', async () => {
    state.post.mockResolvedValueOnce({ authorizationToken: 'permit' }).mockResolvedValueOnce(ticket.id)
    await requestTransfer(
      'a',
      [target, { ...target, id: 'device-2', ownershipVersion: 5 }],
      'dest',
      'recipient',
      ' 调拨 '
    )
    expect(state.post).toHaveBeenLastCalledWith(
      '/my-assets/department-transfers',
      {
        targetDepartmentId: 'dest',
        ownerId: 'recipient',
        reason: '调拨',
        devices: [
          { deviceId: 'device-1', ownershipVersion: 12 },
          { deviceId: 'device-2', ownershipVersion: 5 }
        ],
        opToken: 'permit'
      },
      { signal: state.signal, silent: true }
    )
  })
  it('重复设备、同部门、缺失版本和超过一百台设备不会申请票据', async () => {
    for (const rows of [
      [target, target],
      [{ ...target, departmentId: 'dest' }],
      [{ ...target, ownershipVersion: 0 }],
      Array.from({ length: 101 }, (_, i) => ({ ...target, id: String(i) }))
    ]) {
      await expect(requestTransfer('a', rows, 'dest', 'recipient', '调拨')).rejects.toThrow()
    }
    expect(state.post).not.toHaveBeenCalled()
  })
  it('双岗任一岗已签署后，两岗都不再展示；仅目标主管能代其部门审批', () => {
    const roles = ['tenant.admin', 'dept.manager']
    expect(reviewSlots(ticket, 'reviewer', 'dest', roles)).toEqual(['manager', 'admin'])
    expect(reviewSlots(ticket, 'reviewer', 'other', roles)).toEqual(['admin'])
    expect(reviewSlots(ticket, 'original', 'dest', roles)).toEqual([])
    expect(reviewSlots({ ...ticket, adminApproval: 'reviewer' }, 'reviewer', 'dest', roles)).toEqual([])
    expect(reviewSlots({ ...ticket, state: 'rejected' }, 'reviewer', 'dest', roles)).toEqual([])
  })
  it('审批票据绑定工单、岗位及结论，身份切换阻止执行', async () => {
    state.post.mockResolvedValueOnce({ authorizationToken: 'permit' }).mockResolvedValueOnce('rejected')
    await reviewTransfer('a', ticket.id, 'admin', false, '回绝')
    expect(state.post).toHaveBeenNthCalledWith(
      1,
      '/auth/authorize',
      { scope: 'asset.transfer.review:transfer-1:admin:false', authMode: 'silent' },
      { silent: true, signal: state.signal }
    )
    expect(state.post).toHaveBeenLastCalledWith(
      '/my-assets/department-transfers/transfer-1/review',
      { slot: 'admin', approve: false, reason: '回绝', opToken: 'permit' },
      { silent: true, signal: state.signal }
    )
    state.post.mockReset().mockImplementationOnce(() => {
      state.session = 'b'
      return { authorizationToken: 'expired' }
    })
    await expect(executeTransfer('a', ticket.id)).rejects.toThrow('失效')
    expect(state.post).toHaveBeenCalledTimes(1)
  })
})
