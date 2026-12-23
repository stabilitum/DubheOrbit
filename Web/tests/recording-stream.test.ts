import { afterEach, expect, it, vi } from 'vitest'
import { streamRecording } from '@/lib/api/recording-stream'
import { readManifest, readRecordingMedia } from '@/lib/api/recording-media'

vi.mock('@/lib/api/recording-media', () => ({ readManifest: vi.fn(), readRecordingMedia: vi.fn() }))

class TestBuffer extends EventTarget {
  buffered = { length: 0, start: () => 0, end: () => 1 }
  writes = 0
  appendBuffer() {
    if (++this.writes > 1) this.buffered.length = 1
    queueMicrotask(() => this.dispatchEvent(new Event('updateend')))
  }
}
class TestMedia extends EventTarget {
  static isTypeSupported = () => true
  duration = NaN
  buffer = new TestBuffer()
  addSourceBuffer = () => this.buffer
  endOfStream = vi.fn()
}
const playback = { recordingId: 'rr-1', playbackToken: 'private' }
function setup() {
  const sources: TestMedia[] = []
  vi.stubGlobal('MediaSource', TestMedia)
  const release = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
  vi.spyOn(URL, 'createObjectURL').mockImplementation(object => {
    const source = object as unknown as TestMedia
    sources.push(source)
    queueMicrotask(() => source.dispatchEvent(new Event('sourceopen')))
    return 'blob:fixture'
  })
  const video = Object.assign(new EventTarget(), {
    currentTime: 0,
    paused: true,
    ended: false,
    play: vi.fn(),
    pause: vi.fn(),
    load: vi.fn(),
    removeAttribute: vi.fn()
  }) as unknown as HTMLVideoElement
  const close = new AbortController()
  const report = vi.fn()
  return { sources, release, video, close, report }
}
afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  vi.resetAllMocks()
})

it('只追加连续分片，完成后停止请求；关闭清除视频和对象 URL', async () => {
  const { sources, release, video, close, report } = setup()
  vi.mocked(readManifest).mockResolvedValue({
    status: 'COMPLETED',
    generation: 'one',
    initialization: 'init',
    mimeType: 'video/mp4',
    nextSequence: 0,
    generatedMs: 1000,
    segmentCount: 1,
    sourceExpired: false,
    finished: true,
    segments: [
      { id: 'first', sequence: 0, durationMs: 1000 },
      { id: 'unexpected', sequence: 2, durationMs: 1000 }
    ]
  })
  vi.mocked(readRecordingMedia).mockImplementation(async () => new Response(new Uint8Array([1])))
  streamRecording(video, playback, close.signal, report)
  await vi.waitFor(() => expect(report).toHaveBeenCalledWith('录像已就绪'))
  expect(vi.mocked(readRecordingMedia).mock.calls.map(call => call[1])).toEqual([
    { object: 'init' },
    { object: 'first' }
  ])
  expect(sources[0].endOfStream).toHaveBeenCalledOnce()
  expect(readManifest).toHaveBeenCalledOnce()
  expect(video.play).not.toHaveBeenCalled()
  close.abort()
  expect(video.removeAttribute).toHaveBeenCalledWith('src')
  expect(release).toHaveBeenCalledWith('blob:fixture')
})

it('关闭准备中的录像取消请求，不把迟到的清单送入解码器', async () => {
  const { release, video, close, report } = setup()
  let finish!: (value: Awaited<ReturnType<typeof readManifest>>) => void
  vi.mocked(readManifest).mockImplementation(
    () =>
      new Promise(resolve => {
        finish = resolve
      })
  )
  streamRecording(video, playback, close.signal, report)
  await vi.waitFor(() => expect(readManifest).toHaveBeenCalledOnce())
  close.abort()
  finish({ status: 'PREPARING', segments: [], sourceExpired: false, finished: false })
  await new Promise(resolve => setTimeout(resolve, 0))
  expect(readRecordingMedia).not.toHaveBeenCalled()
  expect(report).not.toHaveBeenCalled()
  expect(release).toHaveBeenCalledOnce()
})
