import { afterEach, describe, expect, it, vi } from 'vitest'

import { subscribeToLiveAlerts } from '@/lib/live-alerts'

class Stream extends EventTarget {
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  close = vi.fn()
}

function setup() {
  vi.useFakeTimers()
  const source = new Stream()
  const opened = vi.fn(function () {
    return source
  })
  vi.stubGlobal('EventSource', opened)
  const lifetime = new AbortController()
  const connection = vi.fn()
  const refresh = vi.fn()
  const start = () => subscribeToLiveAlerts('/stream', lifetime.signal, connection, refresh)
  return { source, lifetime, opened, connection, refresh, start }
}

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('实时告警订阅', () => {
  it('同一批变化只回读一次，断线交由原生连接重试', () => {
    const { source, opened, connection, refresh, start } = setup()
    const close = start()
    source.onopen?.()
    source.dispatchEvent(new Event('changed'))
    vi.advanceTimersByTime(200)
    expect(refresh).toHaveBeenCalledTimes(1)
    source.onerror?.()
    vi.advanceTimersByTime(30_000)
    expect(opened).toHaveBeenCalledTimes(1)
    expect(refresh).toHaveBeenCalledTimes(1)
    expect(connection.mock.calls).toEqual([[true], [false]])
    close()
  })

  it.each(['页面卸载', '撤销会话'])('%s 后取消待回读和晚到的事件', reason => {
    const { source, lifetime, connection, refresh, start } = setup()
    const close = start()
    const lateOpen = source.onopen
    const lateError = source.onerror
    source.dispatchEvent(new Event('changed'))
    if (reason === '页面卸载') close()
    else lifetime.abort()
    source.dispatchEvent(new Event('changed'))
    lateOpen?.()
    lateError?.()
    vi.runAllTimers()
    expect(connection).not.toHaveBeenCalled()
    expect(refresh).not.toHaveBeenCalled()
    close()
    lifetime.abort()
    expect(source.close).toHaveBeenCalledTimes(1)
  })

  it('已撤销的会话不建立新连接', () => {
    const { lifetime, opened, start } = setup()
    lifetime.abort()
    start()()
    expect(opened).not.toHaveBeenCalled()
  })
})
