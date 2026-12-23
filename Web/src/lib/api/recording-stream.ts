import { readManifest, readRecordingMedia } from './recording-media'

export type Playback = { recordingId: string; playbackToken: string }
export type MediaManifest = {
  generation?: string
  initialization?: string
  mimeType?: string
  nextSequence?: number
  generatedMs?: number
  segmentCount?: number
  status: string
  sourceExpired: boolean
  finished: boolean
  segments: { id: string; sequence: number; durationMs: number }[]
}

function contains(ranges: TimeRanges, seconds: number) {
  for (let i = 0; i < ranges.length; i++) if (ranges.start(i) <= seconds && seconds < ranges.end(i)) return true
  return false
}

function waitFor(target: EventTarget, name: string, signal: AbortSignal, start?: () => void) {
  return new Promise<void>((resolve, reject) => {
    signal.throwIfAborted()
    const listeners = new AbortController()
    const finish = (error?: unknown) => {
      listeners.abort()
      if (error) reject(error)
      else resolve()
    }
    const options = { once: true, signal: listeners.signal }
    target.addEventListener(name, () => finish(), options)
    target.addEventListener('error', () => finish(new Error('无法解码视频片段')), options)
    const waiting = AbortSignal.any([signal, AbortSignal.timeout(30_000)])
    waiting.addEventListener('abort', () => finish(signal.aborted ? signal.reason : new Error('视频缓冲超时')), options)
    try {
      start?.()
    } catch (error) {
      finish(error)
    }
  })
}

function delay(signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    signal.throwIfAborted()
    const abort = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort)
      resolve()
    }, 1000)
    signal.addEventListener('abort', abort, { once: true })
  })
}

/** 一个弹窗独占播放器；拖动到缓冲区外时只请求目标附近的片段，关闭时丢弃所有已解码内容。 */
export function streamRecording(
  video: HTMLVideoElement,
  playback: Playback,
  signal: AbortSignal,
  report: (value: string) => void
) {
  signal.throwIfAborted()
  if (typeof MediaSource === 'undefined') throw new Error('浏览器不支持分片录像，请使用新版浏览器')
  let load: AbortController | undefined
  let url: string | undefined
  let buffer: SourceBuffer | undefined
  function release() {
    load?.abort()
    buffer = undefined
    video.pause()
    video.removeAttribute('src')
    video.load()
    if (url) URL.revokeObjectURL(url)
    url = undefined
  }
  signal.addEventListener('abort', release, { once: true })
  function restart(position: number, resume: boolean) {
    release()
    load = new AbortController()
    const reading = AbortSignal.any([signal, load.signal])
    void run(position, resume, reading).catch((error: unknown) => {
      if (reading.aborted) return
      release()
      report(error instanceof Error ? error.message : '无法加载录像')
    })
  }
  video.addEventListener(
    'seeking',
    () => {
      if (buffer && !contains(buffer.buffered, video.currentTime) && !video.ended)
        restart(video.currentTime, !video.paused)
    },
    { signal }
  )
  async function run(position: number, resume: boolean, reading: AbortSignal) {
    const media = new MediaSource()
    url = URL.createObjectURL(media)
    const src = url
    await waitFor(media, 'sourceopen', reading, () => {
      video.src = src
    })
    let next: number | undefined
    let generation: string | undefined
    let target: number | undefined = position
    while (!reading.aborted) {
      const time = target ?? video.currentTime
      const manifest = await readManifest(playback, reading, time, next)
      reading.throwIfAborted()
      if (generation && manifest.generation !== generation) {
        restart(time, target === undefined ? !video.paused : resume)
        return
      }
      const partial = ['SOURCE_EXPIRED', 'FAILED'].includes(manifest.status)
      if (manifest.status === 'DELETED' || (partial && !(manifest.initialization && manifest.segmentCount))) {
        throw new Error(manifest.sourceExpired ? '原件已到期，没有可播放的片段' : '录像不可用')
      }
      if (!buffer && manifest.initialization) {
        if (!manifest.mimeType || !MediaSource.isTypeSupported(manifest.mimeType))
          throw new Error('浏览器不支持该视频编码')
        generation = manifest.generation
        buffer = media.addSourceBuffer(manifest.mimeType)
        await append(buffer, manifest.initialization, reading)
        next = manifest.nextSequence ?? 0
      }
      const current = buffer
      if (current && next !== undefined) {
        const duration = (manifest.generatedMs ?? 0) / 1000
        if (duration > 0 && (!Number.isFinite(media.duration) || duration > media.duration)) media.duration = duration
        if (target !== undefined && duration > 0) target = Math.min(target, Math.max(0, duration - 0.001))
        for (const segment of manifest.segments) {
          if (segment.sequence < next) continue
          if (segment.sequence !== next || !(segment.durationMs > 0)) break
          const now = target ?? video.currentTime
          if (current.buffered.length && current.buffered.end(current.buffered.length - 1) - now > 30) break
          if (now > 10 && current.buffered.length && current.buffered.start(0) < now - 10) {
            await waitFor(current, 'updateend', reading, () => current.remove(0, now - 10))
          }
          await append(current, segment.id, reading)
          next++
          if (target !== undefined && contains(current.buffered, target)) {
            video.currentTime = target
            target = undefined
            if (resume) void video.play().catch(() => {})
          }
        }
        if ((manifest.finished || partial) && next === manifest.segmentCount) {
          media.endOfStream()
          report(partial ? '录像生成未完成，可播放现有片段' : '录像已就绪')
          return
        }
      }
      report(current?.buffered.length ? '可播放已生成片段' : '正在准备录像…')
      await delay(reading)
    }
  }
  async function append(current: SourceBuffer, object: string, reading: AbortSignal) {
    const bytes = await (await readRecordingMedia(playback, { object }, reading)).arrayBuffer()
    await waitFor(current, 'updateend', reading, () => current.appendBuffer(bytes))
  }
  restart(0, false)
}
