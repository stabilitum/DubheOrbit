import { afterEach, expect, it, vi } from 'vitest'
import { writeRecordingFile } from '@/lib/api/recording-file'
import { exportRecording } from '@/lib/api/recording-export'

const post = vi.hoisted(() => vi.fn())
vi.mock('@/lib/http', () => ({ API_BASE_URL: '/api/v1', http: { post } }))
const playback = { recordingId: 'rr-export', playbackToken: 'test-media-ticket' }
const object = '00000000-0000-4000-8000-000000000001'

afterEach(() => {
  post.mockReset()
  vi.unstubAllGlobals()
})

it('按服务端就绪状态读取 MP4，票据只在请求头上，逐块写入目标', async () => {
  const parts: number[] = []
  const createWritable = vi.fn(
    async () =>
      new WritableStream<Uint8Array>({
        write(chunk) {
          parts.push(...chunk)
        }
      })
  )
  vi.stubGlobal('window', { showSaveFilePicker: async () => ({ createWritable }) })
  post.mockResolvedValue({ status: 'READY', object })
  const fetcher = vi.fn(
    async () =>
      new Response(new Uint8Array([1, 2, 3]), { headers: { 'Content-Type': 'video/mp4', 'Content-Length': '3' } })
  )
  vi.stubGlobal('fetch', fetcher)
  await exportRecording(playback, new AbortController().signal)
  expect(fetcher).toHaveBeenCalledWith(
    `/api/v1/remote/recordings/rr-export/export/${object}`,
    expect.objectContaining({
      headers: { 'X-Recording-Ticket': playback.playbackToken },
      redirect: 'error',
      credentials: 'same-origin'
    })
  )
  expect(parts).toEqual([1, 2, 3])
})

it.each([
  [200, null],
  [200, '0'],
  [200, '5'],
  [200, '2'],
  [206, '3']
] as const)('读取录像状态 %i、长度 %s 时不提交不完整的导出', async (status, length) => {
  const abort = vi.fn(),
    close = vi.fn()
  const createWritable = vi.fn(async () => new WritableStream<Uint8Array>({ abort, close }))
  vi.stubGlobal('window', { showSaveFilePicker: async () => ({ createWritable }) })
  post.mockResolvedValue({ status: 'READY', object })
  const headers = new Headers({ 'Content-Type': 'video/mp4' })
  if (length !== null) headers.set('Content-Length', length)
  vi.stubGlobal('fetch', async () => new Response(Uint8Array.of(1, 2, 3), { headers, status }))
  await expect(exportRecording(playback, new AbortController().signal)).rejects.toThrow()
  expect(close).not.toHaveBeenCalled()
  if (status === 200 && (length === '2' || length === '5')) expect(abort).toHaveBeenCalledOnce()
  else expect(createWritable).not.toHaveBeenCalled()
})

it('拒绝响应或身份变更时不打开目标文件写入', async () => {
  const createWritable = vi.fn()
  vi.stubGlobal('window', { showSaveFilePicker: async () => ({ createWritable }) })
  post.mockResolvedValue({ status: 'READY', object })
  vi.stubGlobal('fetch', async () => new Response('无权限', { status: 403 }))
  await expect(exportRecording(playback, new AbortController().signal)).rejects.toThrow()
  const stop = new AbortController()
  post.mockImplementationOnce(async () => {
    stop.abort()
    return { status: 'PREPARING' }
  })
  await expect(exportRecording(playback, stop.signal)).rejects.toThrow()
  expect(createWritable).not.toHaveBeenCalled()
})

it.each([1, 3])('审计正文实际含两个字节而声明 %i 时中止，不提交目标文件', async size => {
  const abort = vi.fn()
  const close = vi.fn()
  const file = { createWritable: async () => new WritableStream<Uint8Array>({ abort, close }) }
  const body = new Response(new Uint8Array([1, 2])).body!
  await expect(writeRecordingFile(body, file, new AbortController().signal, size)).rejects.toThrow()
  expect(abort).toHaveBeenCalledOnce()
  expect(close).not.toHaveBeenCalled()
})

it('多块内容完整时提交文件，写入中撤权时中止并取消来源', async () => {
  for (const revoked of [false, true]) {
    const stop = new AbortController()
    const close = vi.fn()
    const abort = vi.fn()
    const cancel = vi.fn()
    let count = 0
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(Uint8Array.of(++count))
        if (!revoked && count === 2) controller.close()
      },
      cancel
    })
    const chunks: number[] = []
    const file = {
      createWritable: async () =>
        new WritableStream<Uint8Array>({
          write(chunk) {
            chunks.push(...chunk)
            if (revoked) stop.abort()
          },
          close,
          abort
        })
    }
    const result = writeRecordingFile(body, file, stop.signal, revoked ? 100 : 2)
    if (revoked) {
      await expect(result).rejects.toMatchObject({ name: 'AbortError' })
      expect(abort).toHaveBeenCalledOnce()
      expect(close).not.toHaveBeenCalled()
      expect(cancel).toHaveBeenCalledOnce()
    } else {
      await result
      expect(chunks).toEqual([1, 2])
      expect(close).toHaveBeenCalledOnce()
    }
  }
})
