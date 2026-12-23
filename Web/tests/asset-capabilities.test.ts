import { beforeEach, describe, expect, it, vi } from 'vitest'
import { changeCapability, createCapability, type CapabilityRequest } from '@/lib/api/asset-capabilities'

const state = vi.hoisted(() => ({ session: 'tenant-a', signal: new AbortController().signal, post: vi.fn() }))
vi.mock('@/lib/auth-session', () => ({ getSessionId: () => state.session, getSessionSignal: () => state.signal }))
vi.mock('@/lib/http', () => ({ http: { post: state.post } }))

const request: CapabilityRequest = {
  kind: 'work_order',
  device: 'd1',
  partner: 'member-2',
  action: 'connect',
  protocol: 'ssh',
  minutes: 30,
  reason: '排查连接状态'
}
const options = { signal: state.signal, silent: true }
beforeEach(() => {
  state.session = 'tenant-a'
  state.post.mockReset()
})

describe('设备临时能力', () => {
  it('发起工单时提交单设备、动作、协议与授权人', async () => {
    state.post.mockResolvedValueOnce({ authorizationToken: 'permit' }).mockResolvedValueOnce('ticket')
    await expect(createCapability('tenant-a', request)).resolves.toBe('ticket')
    expect(state.post).toHaveBeenNthCalledWith(
      1,
      '/auth/authorize',
      { scope: 'asset.capability.issue', authMode: 'silent' },
      options
    )
    expect(state.post).toHaveBeenLastCalledWith('/my-assets/capabilities', { ...request, opToken: 'permit' }, options)
  })
  it.each(['close', 'approve'] as const)('操作 %s 的票据绑定工单与动作', async action => {
    state.post.mockResolvedValueOnce({ authorizationToken: 'permit' }).mockResolvedValueOnce(true)
    await changeCapability('tenant-a', 'ticket-1', action, '处理原因')
    expect(state.post).toHaveBeenNthCalledWith(
      1,
      '/auth/authorize',
      { scope: `asset.capability.${action}:ticket-1`, authMode: 'silent' },
      options
    )
    expect(state.post).toHaveBeenLastCalledWith(
      `/my-assets/capabilities/ticket-1/${action}`,
      { opToken: 'permit', reason: '处理原因' },
      options
    )
  })
  it('授权期间切换身份时丢弃票据', async () => {
    state.post.mockImplementationOnce(() => {
      state.session = 'tenant-b'
      return { authorizationToken: 'old' }
    })
    await expect(changeCapability('tenant-a', 'ticket-1', 'close', '结束')).rejects.toThrow('失效')
    expect(state.post).toHaveBeenCalledTimes(1)
  })
})
