/** 仅由真实的前台操作触发；定时器只合并已发生的操作，空闲页面不续期。 */
export function trackSessionActivity(
  notify: (signal: AbortSignal) => Promise<{ sessionIdleTimeoutSeconds: number }>,
  active: () => boolean,
  onFailure?: () => void
) {
  let interval = 15_000
  let next = 0
  let busy = false
  let stopped = false
  let timer: ReturnType<typeof setTimeout> | undefined
  let failure: ReturnType<typeof setTimeout> | undefined
  let request: AbortController | undefined

  function cancelPending() {
    clearTimeout(failure)
    failure = undefined
    clearTimeout(timer)
    timer = undefined
    request?.abort()
  }

  async function send() {
    timer = undefined
    if (stopped || busy || !active() || document.visibilityState !== 'visible') return
    busy = true
    next = Date.now() + interval
    try {
      request = new AbortController()
      const { sessionIdleTimeoutSeconds } = await notify(request.signal)
      if (Number.isSafeInteger(sessionIdleTimeoutSeconds) && sessionIdleTimeoutSeconds > 0) {
        interval = Math.max(1000, Math.min(60_000, Math.floor((sessionIdleTimeoutSeconds * 1000) / 3)))
      }
    } catch {
      // 导航时浏览器可能先拒绝 fetch 再派发 pagehide。给卸载流程留出取消机会，避免旧页面锁住其他标签。
      if (onFailure && !request?.signal.aborted && !stopped) {
        failure = setTimeout(() => {
          failure = undefined
          if (!stopped && active()) onFailure()
        }, 250)
      }
    } finally {
      next = Date.now() + interval
      busy = false
      request = undefined
    }
  }

  function activity(event: Event) {
    if (
      !event.isTrusted ||
      stopped ||
      busy ||
      timer !== undefined ||
      !active() ||
      document.visibilityState !== 'visible'
    )
      return
    const delay = next - Date.now()
    if (delay <= 0) void send()
    else timer = setTimeout(() => void send(), delay)
  }

  const events = ['pointerdown', 'pointermove', 'keydown', 'wheel', 'focus'] as const
  for (const event of events) window.addEventListener(event, activity, { passive: true })
  window.addEventListener('pagehide', cancelPending)
  return () => {
    stopped = true
    cancelPending()
    window.removeEventListener('pagehide', cancelPending)
    for (const event of events) window.removeEventListener(event, activity)
  }
}
