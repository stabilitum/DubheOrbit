import { beforeEach, describe, expect, it, vi } from 'vitest'

import { getUserInfo, login, logout, register } from '@/lib/api/auth'
import { getSessionId } from '@/lib/auth-session'
import { createAuthStore } from '@/stores/auth/auth-store'

const identity = vi.hoisted(() => ({ id: null as string | null, generation: 0 }))
vi.mock('@/lib/auth-session', () => ({
  getSessionId: () => identity.id,
  getAuthGeneration: () => identity.generation,
  setSession: (id: string) => {
    identity.id = id
    identity.generation++
  },
  clearSession: () => {
    identity.id = null
    identity.generation++
  }
}))
vi.mock('@/lib/api/auth', () => ({ getUserInfo: vi.fn(), login: vi.fn(), register: vi.fn(), logout: vi.fn() }))
type Profile = Awaited<ReturnType<typeof getUserInfo>>
const profile = (sessionId: string, permissions: string[]) =>
  ({ sessionId, username: 'operator', permissions, roles: [] }) as unknown as Profile
const params = { username: 'operator', password: 'test-only', tenantCode: 'b' }

beforeEach(() => {
  identity.id = 'old'
  identity.generation = 0
  vi.resetAllMocks()
})

describe('切换身份期间的授权状态', () => {
  it('获取新档案时立即隐藏旧权限，迟到的失败不能清理另一个已建立的身份', async () => {
    const store = createAuthStore()
    vi.mocked(getUserInfo).mockResolvedValueOnce(profile('old', ['write']))
    await store.getState().loadUser()
    let rejectFirst!: (reason: Error) => void
    const firstProfile = new Promise<Profile>((_, reject) => {
      rejectFirst = reject
    })
    vi.mocked(getUserInfo).mockReturnValueOnce(firstProfile)
    const pendingLogin = store.getState().loadUser()
    vi.mocked(login).mockResolvedValueOnce({ sessionId: 'first', expiresAt: 1, cookieName: 'test' })
    await store.getState().login(params)
    await Promise.resolve()
    expect(store.getState().permissions).toEqual([])
    expect(store.getState().user).toBeNull()
    vi.mocked(login).mockResolvedValueOnce({ sessionId: 'second', expiresAt: 2, cookieName: 'test' })
    vi.mocked(getUserInfo).mockResolvedValueOnce(profile('second', ['read']))
    await store.getState().login({ ...params, tenantCode: 'c' })
    expect(getUserInfo).toHaveBeenCalledTimes(2)
    await store.getState().loadUser()
    rejectFirst(new Error('旧请求失败'))
    await expect(pendingLogin).rejects.toThrow('旧请求失败')
    expect(getSessionId()).toBe('second')
    expect(store.getState().permissions).toEqual(['read'])
  })

  it('关闭普通验证码时省略空挑战 ID，有效挑战原样提交', async () => {
    const store = createAuthStore()
    vi.mocked(login).mockResolvedValue({ sessionId: 'new', expiresAt: 1, cookieName: 'test' })
    await store.getState().login({ ...params, uuid: '' })
    expect(login).toHaveBeenLastCalledWith(expect.objectContaining({ captchaId: undefined }))
    await store.getState().login({ ...params, reauthenticate: true, uuid: 'challenge', captcha: 'AB2C' })
    expect(login).toHaveBeenLastCalledWith(
      expect.objectContaining({ captchaId: 'challenge', code: 'AB2C', reauthenticate: true })
    )
  })
  it('旧会话的登出响应迟到时保留新租户的身份和权限', async () => {
    const store = createAuthStore()
    let finish!: () => void
    vi.mocked(logout).mockReturnValueOnce(
      new Promise<void>(resolve => {
        finish = resolve
      })
    )
    const pending = store.getState().logout()
    vi.mocked(login).mockResolvedValueOnce({ sessionId: 'second', expiresAt: 2, cookieName: 'test' })
    vi.mocked(getUserInfo).mockResolvedValueOnce(profile('second', ['read']))
    await store.getState().login(params)
    await store.getState().loadUser()
    finish()
    expect(await pending).toBe(false)
    expect(getSessionId()).toBe('second')
    expect(store.getState().permissions).toEqual(['read'])
  })

  it.each([null, 'old'])('邀请注册只返回租户标识，保留原有会话状态 %s', async original => {
    identity.id = original
    const store = createAuthStore()
    vi.mocked(register).mockResolvedValue({ tenantCode: 'demo' })
    vi.mocked(getUserInfo).mockResolvedValue(profile('old', ['write']))
    const registration = {
      username: 'operator',
      password: 'test-only1',
      confirmPassword: 'test-only1',
      invitationCode: 'test',
      code: ''
    }
    await expect(store.getState().register(registration)).resolves.toEqual({ tenantCode: 'demo' })
    expect(register).toHaveBeenCalledWith(registration)
    expect(getSessionId()).toBe(original)
    expect(getUserInfo).not.toHaveBeenCalled()
    expect(store.getState().permissions).toEqual([])
  })

  it('会话摘要不匹配的同名账号不能写入档案或权限', async () => {
    const store = createAuthStore()
    vi.mocked(getUserInfo).mockResolvedValueOnce(profile('other', ['write']))
    await expect(store.getState().loadUser()).rejects.toThrow('登录身份已变更')
    expect(getSessionId()).toBeNull()
    expect(store.getState().permissions).toEqual([])
  })
})
