const prefix = 'adms.screen-lock.v2:'
const pending = 'pending:'
const key = (session: string) => prefix + session
const changed = 'adms:screen-lock'
const released = 'adms.screen-unlock.v2'
const memory = new Map<string, string>()
let revision = 0

export const getScreenLockRevision = () => revision

function valueFor(session: string) {
  try {
    return localStorage.getItem(key(session)) ?? sessionStorage.getItem(key(session)) ?? memory.get(session)
  } catch {
    return memory.get(session)
  }
}

function markerOf(value: string | null | undefined) {
  return value?.startsWith(pending) ? value.slice(pending.length) : (value ?? null)
}

/** 标记只用于恢复遮罩。解锁仍须服务端校验当前会话和锁屏密码。 */
export function readScreenLock(session: string | null) {
  return session ? markerOf(valueFor(session)) : null
}

export function isScreenLockPending(session: string) {
  return valueFor(session)?.startsWith(pending) === true
}

function remember(session: string, value: string | null) {
  revision++
  if (value) memory.set(session, value)
  else memory.delete(session)
  try {
    if (value) sessionStorage.setItem(key(session), value)
    else sessionStorage.removeItem(key(session))
  } catch {
    // 标签页存储受限时仍使用内存标记。
  }
}

/** 无服务端标记时先遮住页面，待服务端登记后再允许解锁。 */
export function writeScreenLock(session: string, confirmedMarker?: string) {
  const value = confirmedMarker ?? pending + crypto.randomUUID()
  remember(session, value)
  try {
    localStorage.setItem(key(session), value)
  } catch {
    // 禁用共享存储时，当前页面仍保持锁定。
  }
  window.dispatchEvent(new Event(changed))
}

export function removeScreenLock(session: string | null) {
  if (!session) return
  const marker = readScreenLock(session)
  remember(session, null)
  try {
    localStorage.removeItem(key(session))
    if (marker) localStorage.setItem(released, JSON.stringify({ session, marker }))
    sessionStorage.removeItem(`adms.screen-lock.v1:${session}`)
  } catch {
    // 禁用存储时仍允许结束当前页面的登录。
  }
  window.dispatchEvent(new Event(changed))
}

/** 只处理同一轮请求的结果，允许明确已解除的锁在离线标签页恢复。 */
export function reconcileScreenLock(session: string, previous: string | null, serverMarker: string | null) {
  if (previous !== readScreenLock(session)) return
  if (serverMarker && (serverMarker !== previous || isScreenLockPending(session))) {
    writeScreenLock(session, serverMarker)
  } else if (!serverMarker && previous && !isScreenLockPending(session)) {
    removeScreenLock(session)
  }
}

export function subscribeScreenLock(notify: () => void) {
  function storage(event: StorageEvent) {
    if (event.storageArea !== localStorage) return
    if (event.key === released && event.newValue) {
      try {
        const { session, marker } = JSON.parse(event.newValue)
        if (!localStorage.getItem(key(session)) && readScreenLock(session) === marker) remember(session, null)
      } catch {
        return
      }
    } else if (event.key?.startsWith(prefix)) {
      const value = localStorage.getItem(event.key)
      if (value) remember(event.key.slice(prefix.length), value)
    } else if (event.key !== null) return
    notify()
  }
  window.addEventListener(changed, notify)
  window.addEventListener('storage', storage)
  return () => {
    window.removeEventListener(changed, notify)
    window.removeEventListener('storage', storage)
  }
}
