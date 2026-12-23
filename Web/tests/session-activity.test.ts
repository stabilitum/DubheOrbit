import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import { trackSessionActivity } from '@/lib/session-activity'

const listeners = new Map<string, (event: { isTrusted: boolean }) => void>()
const visibility = { visibilityState: 'visible' }
const fire = (trusted = true) => listeners.get('keydown')?.({ isTrusted: trusted })

beforeEach(() => {
  vi.useFakeTimers()
  visibility.visibilityState = 'visible'
  vi.stubGlobal('document', visibility)
  vi.stubGlobal('window', {
    addEventListener: (type: string, listener: (event: { isTrusted: boolean }) => void) =>
      listeners.set(type, listener),
    removeEventListener: (type: string) => listeners.delete(type)
  })
})

afterEach(() => {
  listeners.clear()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

it('隐藏、合成及空闲均不续期；一次真实操作只产生一个并发上报', async () => {
  let finish!: (value: { sessionIdleTimeoutSeconds: number }) => void
  const notify = vi.fn(
    () =>
      new Promise<{ sessionIdleTimeoutSeconds: number }>(resolve => {
        finish = resolve
      })
  )
  const stop = trackSessionActivity(notify, () => true)
  fire(false)
  visibility.visibilityState = 'hidden'
  fire()
  await vi.advanceTimersByTimeAsync(120_000)
  expect(notify).not.toHaveBeenCalled()
  visibility.visibilityState = 'visible'
  fire()
  fire()
  expect(notify).toHaveBeenCalledTimes(1)
  finish({ sessionIdleTimeoutSeconds: 30 })
  await vi.advanceTimersByTimeAsync(60_000)
  expect(notify).toHaveBeenCalledTimes(1)
  fire()
  expect(notify).toHaveBeenCalledTimes(2)
  stop()
  finish({ sessionIdleTimeoutSeconds: 30 })
})

it('离开页面时取消在途上报，恢复页面后重新接受真实操作', async () => {
  const notify = vi.fn(
    (signal: AbortSignal) =>
      new Promise<{ sessionIdleTimeoutSeconds: number }>((_, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true })
      })
  )
  const stop = trackSessionActivity(notify, () => true)
  fire()
  listeners.get('pagehide')?.({ isTrusted: true })
  expect(notify.mock.calls[0][0].aborted).toBe(true)
  await vi.advanceTimersByTimeAsync(15_000)
  fire()
  expect(notify.mock.calls[1][0].aborted).toBe(false)
  stop()
  expect(notify.mock.calls[1][0].aborted).toBe(true)
})

it('导航先中止请求再触发 pagehide 时不锁定其他页面，仍在使用的页面续期失败时锁定', async () => {
  const lock = vi.fn()
  const notify = vi.fn().mockRejectedValue(new TypeError('网络请求中断'))
  const stop = trackSessionActivity(notify, () => true, lock)
  fire()
  await vi.advanceTimersByTimeAsync(1)
  listeners.get('pagehide')?.({ isTrusted: true })
  await vi.advanceTimersByTimeAsync(15_000)
  expect(lock).not.toHaveBeenCalled()
  fire()
  await vi.advanceTimersByTimeAsync(250)
  expect(lock).toHaveBeenCalledTimes(1)
  stop()
})

it('按服务端空闲窗口合并连续操作，切换身份或卸载后取消待发上报', async () => {
  let active = true
  const notify = vi.fn(async () => ({ sessionIdleTimeoutSeconds: 6 }))
  const stop = trackSessionActivity(notify, () => active)
  fire()
  await vi.advanceTimersByTimeAsync(0)
  fire()
  fire()
  await vi.advanceTimersByTimeAsync(1999)
  expect(notify).toHaveBeenCalledTimes(1)
  await vi.advanceTimersByTimeAsync(1)
  expect(notify).toHaveBeenCalledTimes(2)
  fire()
  active = false
  await vi.advanceTimersByTimeAsync(2000)
  expect(notify).toHaveBeenCalledTimes(2)
  active = true
  fire()
  await vi.advanceTimersByTimeAsync(0)
  fire()
  stop()
  await vi.advanceTimersByTimeAsync(10_000)
  expect(listeners.size).toBe(0)
  expect(notify).toHaveBeenCalledTimes(3)
})
