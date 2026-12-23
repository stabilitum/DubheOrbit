import type { MediaManifest, Playback } from './recording-stream'
import { API_BASE_URL } from '@/lib/http'

/** 一次只取一个清单或 MP4 片段，媒体票据仅随同源请求头发送。 */
export async function readRecordingMedia(
  playback: Playback,
  request: { object: string } | { position: number; next?: number },
  signal: AbortSignal
) {
  if (!/^[\w-]{1,128}$/.test(playback.recordingId)) throw new Error('录像编号无效')
  const url = new URL(`${API_BASE_URL}/remote/recordings/${playback.recordingId}/media`, location.origin)
  if ('object' in request) {
    if (!/^[a-f0-9-]{36}$/i.test(request.object)) throw new Error('录像片段编号无效')
    url.pathname += `/${request.object}`
  } else {
    url.searchParams.set('positionMs', String(Math.max(0, Math.floor(request.position * 1000))))
    if (request.next !== undefined) url.searchParams.set('nextSequence', String(request.next))
  }
  const response = await fetch(url, {
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'X-Recording-Ticket': playback.playbackToken, 'X-Requested-With': 'XMLHttpRequest' },
    signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)])
  })
  if ([401, 403].includes(response.status)) throw new Error('录像授权已失效，请关闭后重新打开')
  const type = response.headers.get('content-type')?.split(';')[0]?.trim()
  if (!response.ok || type !== ('object' in request ? 'video/mp4' : 'application/json')) {
    throw new Error('无法读取录像，请稍后重试')
  }
  return response
}

export async function readManifest(playback: Playback, signal: AbortSignal, position: number, next?: number) {
  const response = await readRecordingMedia(playback, { position, next }, signal)
  const result = (await response.json()) as { code: number; data?: MediaManifest }
  const data = result.data
  if (
    result.code !== 0 ||
    !data ||
    !Array.isArray(data.segments) ||
    typeof data.finished !== 'boolean' ||
    typeof data.sourceExpired !== 'boolean' ||
    typeof data.status !== 'string'
  )
    throw new Error('录像播放清单无效')
  return data
}
