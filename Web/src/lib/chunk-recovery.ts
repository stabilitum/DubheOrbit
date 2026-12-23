const RECOVERY_STORAGE_KEY = 'adms:chunk-load-recovery-at'
const RECOVERY_COOLDOWN_MS = 30_000

export function isChunkLoadError(error: unknown) {
  return (
    error instanceof Error &&
    /ChunkLoadError|Failed to fetch dynamically imported module|Importing a module script failed|Failed to load module script/i.test(
      `${error.name} ${error.message}`
    )
  )
}

/** 只对失效的构建分片自动重载。无法跨刷新保存标记时交给手动重试，避免死循环。 */
export function recoverFromChunkLoadError(
  error: unknown,
  host: { sessionStorage: Pick<Storage, 'getItem' | 'setItem'>; location: Pick<Location, 'reload'> } = window,
  now = Date.now()
) {
  if (!isChunkLoadError(error)) return false
  try {
    const previous = Number(host.sessionStorage.getItem(RECOVERY_STORAGE_KEY))
    if (previous > 0 && now - previous < RECOVERY_COOLDOWN_MS) return false
    host.sessionStorage.setItem(RECOVERY_STORAGE_KEY, String(now))
  } catch {
    return false
  }
  host.location.reload()
  return true
}

export function registerVitePreloadRecovery() {
  window.addEventListener('vite:preloadError', event => {
    if (recoverFromChunkLoadError((event as Event & { payload: unknown }).payload)) event.preventDefault()
  })
}
