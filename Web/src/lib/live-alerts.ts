/** 将短时间内的告警变更合并为一次回读。会话撤销或页面退订后忽略已入队的事件。 */
export function subscribeToLiveAlerts(
  url: string,
  signal: AbortSignal,
  connectionChanged: (connected: boolean) => void,
  refresh: () => void
) {
  if (signal.aborted) return () => {}
  const source = new EventSource(url)
  let closed = false
  let timer: ReturnType<typeof setTimeout> | undefined
  const changed = () => {
    if (closed || timer !== undefined) return
    timer = setTimeout(() => {
      timer = undefined
      if (!closed) refresh()
    }, 200)
  }
  source.onopen = () => {
    if (closed) return
    connectionChanged(true)
    changed()
  }
  source.onerror = () => {
    if (!closed) connectionChanged(false)
  }
  source.addEventListener('changed', changed)
  const close = () => {
    if (closed) return
    closed = true
    clearTimeout(timer)
    signal.removeEventListener('abort', close)
    source.removeEventListener('changed', changed)
    source.onopen = source.onerror = null
    source.close()
  }
  signal.addEventListener('abort', close, { once: true })
  return close
}
