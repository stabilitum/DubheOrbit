import { beforeEach, describe, expect, it, vi } from 'vitest'

import { policyFromForm, publishSnmpPolicy, savePolicy } from '@/lib/api/platform-policies'

const state = vi.hoisted(() => ({ session: 'session-a', post: vi.fn() }))
vi.mock('@/lib/auth-session', () => ({ getSessionId: () => state.session }))
vi.mock('@/lib/http', () => ({ http: { post: state.post } }))

const target = 'connection-target-policy'
function networks() {
  const form = new FormData()
  form.append('allowCidrs', '10.10.0.0/16\n\n10.10.0.0/16')
  form.append('denyCidrs', '10.10.20.0/24')
  return form
}
describe('平台策略编辑', () => {
  beforeEach(() => {
    state.session = 'session-a'
    state.post.mockReset()
  })
  it('每次保存都使用新票据；正文只含可编辑字段', async () => {
    const form = networks()
    form.append('tenantId', 'untrusted')
    for (const token of ['first', 'second']) {
      state.post.mockResolvedValueOnce({ authorizationToken: token }).mockResolvedValueOnce({})
      await savePolicy(target, form, state.session)
      expect(state.post).toHaveBeenLastCalledWith(
        '/system/settings/connection-target-policy',
        {
          allowCidrs: ['10.10.0.0/16'],
          denyCidrs: ['10.10.20.0/24'],
          opToken: token
        },
        { silent: true }
      )
    }
    expect(state.post).toHaveBeenCalledTimes(4)
  })
  it('会话设置只提交整数秒数，其他面板的字段不写回', async () => {
    const form = new FormData()
    form.set('siteName', '其他面板')
    for (const value of ['', '59', '604801', '60.5']) {
      form.set('sessionIdleTimeoutSeconds', value)
      expect(() => policyFromForm('session', form)).toThrow()
    }
    for (const seconds of [60, 604800]) {
      form.set('sessionIdleTimeoutSeconds', String(seconds))
      state.post.mockResolvedValueOnce({ authorizationToken: 'ticket' }).mockResolvedValueOnce({})
      await savePolicy('session', form, state.session)
      expect(state.post).toHaveBeenLastCalledWith(
        '/system/settings/customization',
        { sessionIdleTimeoutSeconds: seconds, opToken: 'ticket' },
        { silent: true }
      )
    }
  })
  it('申请授权期间切换身份时不提交策略', async () => {
    state.post.mockImplementationOnce(async () => {
      state.session = 'session-b'
      return { authorizationToken: 'old' }
    })
    await expect(savePolicy(target, networks(), 'session-a')).rejects.toThrow('失效')
    expect(state.post).toHaveBeenCalledTimes(1)
  })
  it('SNMP 的 OID 重名不能静默覆盖；配置使用独立授权并保留零次重试', async () => {
    const form = new FormData()
    for (const [key, value] of Object.entries({
      intervalSeconds: '60',
      timeoutMs: '1000',
      retries: '0',
      maxSamples: '100',
      version: 'v2c',
      targetHost: '',
      targetPort: '161',
      trapListenHost: '127.0.0.1',
      trapListenPort: '1162',
      oids: 'uptime=1.3.6.1\nuptime=.1.3.6.1.1'
    }))
      form.set(key, value)
    await expect(savePolicy('snmp', form, state.session)).rejects.toThrow('OID 名称重复')
    expect(state.post).not.toHaveBeenCalled()
    form.set('oids', 'custom=.1.3.6.1.1')
    state.post.mockResolvedValueOnce({ authorizationToken: 'ticket' }).mockResolvedValueOnce({})
    await savePolicy('snmp', form, state.session)
    expect(state.post.mock.calls[0][1].scope).toBe('snmp.config.write')
    expect(state.post).toHaveBeenLastCalledWith(
      '/snmp/config',
      expect.objectContaining({
        retries: 0,
        pollingEnabled: false,
        oids: { custom: '.1.3.6.1.1' },
        opToken: 'ticket'
      }),
      { silent: true }
    )
  })
  it('运行器未确认时保留未生效的结果，重新下发使用新票据', async () => {
    for (const [ticket, status] of [
      ['first', 'written'],
      ['second', 'reloaded']
    ]) {
      state.post
        .mockResolvedValueOnce({ authorizationToken: ticket })
        .mockResolvedValueOnce({ status, desiredRevision: ticket })
      await expect(publishSnmpPolicy(state.session)).resolves.toEqual({ status, desiredRevision: ticket })
      expect(state.post).toHaveBeenLastCalledWith('/snmp/push', { opToken: ticket }, { silent: true })
    }
  })
  it('查询上限小于一页时拒绝保存', () => {
    const form = new FormData()
    for (const [key, value] of Object.entries({
      connectTimeoutSeconds: 10,
      queryTimeoutSeconds: 60,
      sessionLimit: 3,
      pageSize: 30,
      maxRows: 10
    }))
      form.set(key, String(value))
    expect(() => policyFromForm('database-connections', form)).toThrow('查询行数上限不能小于每页行数')
  })
})
