import { afterEach, expect, it, vi } from 'vitest'

import { clearSession, getSessionSignal, setSession } from '@/lib/auth-session'
import { downloadFile } from '@/lib/http'

vi.mock('@/stores/tabs', () => ({ bindTabsToSession: vi.fn() }))
vi.mock('@/components/ui/toast', () => ({ toast: { add: vi.fn() } }))

afterEach(() => {
  clearSession()
  vi.unstubAllGlobals()
})

it('切换同名用户时中止上一租户尚未读取完的文件，不触发浏览器保存', async () => {
  vi.stubGlobal('window', Object.assign(new EventTarget(), { location: { origin: 'https://adms.test' } }))
  const createElement = vi.fn()
  vi.stubGlobal('document', { createElement })
  setSession('tenant-a-session')
  const old = getSessionSignal()
  let began!: () => void
  const reading = new Promise<void>(resolve => {
    began = resolve
  })
  let transfer: AbortSignal | undefined
  vi.stubGlobal('fetch', async (_url: URL, init: RequestInit) => {
    transfer = init.signal ?? undefined
    return {
      status: 200,
      ok: true,
      headers: new Headers(),
      blob: () =>
        new Promise<Blob>((_, reject) => {
          transfer!.addEventListener('abort', () => reject(new DOMException('读取已取消', 'AbortError')), {
            once: true
          })
          began()
        })
    }
  })
  const download = downloadFile('/recordings/example/download')
  await reading
  setSession('tenant-b-session')
  expect(old.aborted).toBe(true)
  expect(transfer?.aborted).toBe(true)
  expect(getSessionSignal().aborted).toBe(false)
  await expect(download).rejects.toThrow()
  expect(createElement).not.toHaveBeenCalled()
})
