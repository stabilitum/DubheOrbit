import { afterEach, expect, it, vi } from 'vitest'
import { readManifest, readRecordingMedia } from '@/lib/api/recording-media'

vi.mock('@/lib/http', () => ({ API_BASE_URL: '/api/v1' }))
const playback = { recordingId: 'rr-1', playbackToken: 'ticket-in-header' }
afterEach(() => vi.unstubAllGlobals())

it('票据不出现在 URL、缓存或重定向中，关闭后取消仍在读取的请求', async () => {
  const close = new AbortController()
  vi.stubGlobal('location', { origin: 'https://test.invalid' })
  const fetcher = vi.fn(async (_url: URL, init: RequestInit) => {
    const signal = init.signal!
    return new Promise<Response>((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)))
  })
  vi.stubGlobal('fetch', fetcher)
  const pending = readManifest(playback, close.signal, 12.5, 4)
  const [url, options] = fetcher.mock.calls[0]
  expect(url.href).toBe('https://test.invalid/api/v1/remote/recordings/rr-1/media?positionMs=12500&nextSequence=4')
  expect(options).toMatchObject({
    redirect: 'error',
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'X-Recording-Ticket': 'ticket-in-header' }
  })
  close.abort()
  await expect(pending).rejects.toMatchObject({ name: 'AbortError' })
})

it('拒绝失效票据和代理返回的登录页，禁止把响应当作视频交给解码器', async () => {
  vi.stubGlobal('location', { origin: 'https://test.invalid' })
  const fetcher = vi
    .fn()
    .mockResolvedValueOnce(new Response(null, { status: 401 }))
    .mockResolvedValueOnce(new Response('<html>', { headers: { 'content-type': 'text/html' } }))
  vi.stubGlobal('fetch', fetcher)
  const object = { object: '00000000-0000-4000-8000-000000000001' }
  const signal = new AbortController().signal
  await expect(readRecordingMedia(playback, object, signal)).rejects.toThrow('授权已失效')
  await expect(readRecordingMedia(playback, object, signal)).rejects.toThrow('无法读取录像')
  await expect(readRecordingMedia(playback, { object: '../other' }, signal)).rejects.toThrow('编号无效')
  expect(fetcher).toHaveBeenCalledTimes(2)
})
