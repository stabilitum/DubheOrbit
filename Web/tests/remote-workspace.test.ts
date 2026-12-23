import { afterEach, expect, it, vi } from 'vitest'

import { focusRemoteWorkspace, onWorkspaceDevice, resolveWorkspaceTarget } from '@/lib/remote-workspace'

const identity = vi.hoisted(() => ({ value: 'session-a', lifetime: new AbortController() }))
vi.mock('@/lib/auth-session', () => ({
  getSessionId: () => identity.value,
  getSessionSignal: () => identity.lifetime.signal
}))

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
  identity.value = 'session-a'
  identity.lifetime = new AbortController()
})

function windowPair() {
  const target = Object.assign(new EventTarget(), {
    location: { origin: 'https://adms.test', pathname: '/terminal', replace: vi.fn() },
    closed: false,
    focus: vi.fn()
  })
  const open = vi.fn(() => target)
  vi.stubGlobal('window', Object.assign(target, { open, setTimeout }))
  return { target, open }
}

it('连续打开两个设备会聚焦同名窗口，不重载已打开的工作区', () => {
  const { open, target } = windowPair()
  const select = vi.fn()
  const stop = onWorkspaceDevice(select)
  focusRemoteWorkspace('first')
  focusRemoteWorkspace('second')
  expect(select.mock.calls).toEqual([['first'], ['second']])
  expect(open.mock.calls[0]).toEqual(open.mock.calls[1])
  expect(target.location.replace).not.toHaveBeenCalled()
  expect(target.focus).toHaveBeenCalledTimes(2)
  stop()
})

it('等待页面加载时换身份会取消原设备请求', () => {
  vi.useFakeTimers()
  windowPair()
  focusRemoteWorkspace('old-device')
  identity.lifetime.abort()
  identity.value = 'session-b'
  const select = vi.fn()
  const stop = onWorkspaceDevice(select)
  vi.advanceTimersByTime(500)
  expect(select).not.toHaveBeenCalled()
  stop()
})

it('工作区带尾斜杠时不重载，加载期只投递最后一次设备选择', () => {
  vi.useFakeTimers()
  const { target } = windowPair()
  target.location.pathname = '/terminal/'
  focusRemoteWorkspace('first')
  focusRemoteWorkspace('second')
  const select = vi.fn()
  const stop = onWorkspaceDevice(select)
  vi.advanceTimersByTime(600)
  expect(select.mock.calls).toEqual([['second']])
  expect(target.location.replace).not.toHaveBeenCalled()
  stop()
})

const catalog = { canConnect: true, items: [{ id: 'server', name: '测试设备', protocols: ['ssh', 'rdp'] }] }
const openTabs = [
  { device: { id: 'other', name: '同名设备' }, protocol: 'ssh', sessionId: 'other-session' },
  { device: { id: 'server', name: '旧名称' }, protocol: 'rdp', sessionId: 'rdp-session' }
]

it('跨窗按当前目录首选协议申请授权，同设备的另一个协议复用原标签', () => {
  expect(resolveWorkspaceTarget(catalog, 'server', openTabs)).toEqual({
    id: 'server',
    name: '测试设备',
    protocol: 'ssh',
    existing: undefined
  })
  expect(resolveWorkspaceTarget(catalog, 'server', openTabs, 'rdp')?.existing).toBe('rdp-session')
})

it('已有标签不能代替当前目录授权', () => {
  expect(resolveWorkspaceTarget({ ...catalog, canConnect: false }, 'server', openTabs, 'rdp')).toBeNull()
  expect(resolveWorkspaceTarget(catalog, 'other', openTabs)).toBeNull()
  expect(
    resolveWorkspaceTarget(
      { ...catalog, items: [{ ...catalog.items[0], protocols: ['ssh'] }] },
      'server',
      openTabs,
      'rdp'
    )
  ).toBeNull()
})

it('首选协议必须在授权目录中，撤权后回退到第一项', () => {
  const device = { ...catalog.items[0], preferredProtocol: 'rdp' }
  const directory = { ...catalog, items: [device] }
  expect(resolveWorkspaceTarget(directory, 'server', openTabs)?.existing).toBe('rdp-session')
  device.preferredProtocol = 'telnet'
  expect(resolveWorkspaceTarget(directory, 'server', openTabs)?.protocol).toBe('ssh')
})

it('同一投递重复到达只处理一次并再次回执', () => {
  const { target } = windowPair()
  const select = vi.fn()
  const stop = onWorkspaceDevice(select)
  for (let index = 0; index < 20; index++) {
    const event = new CustomEvent('adms:remote-select-device', {
      cancelable: true,
      detail: { session: identity.value, device: 'server', requestId: 'same' }
    })
    expect(target.dispatchEvent(event)).toBe(false)
  }
  expect(select).toHaveBeenCalledTimes(1)
  stop()
})
