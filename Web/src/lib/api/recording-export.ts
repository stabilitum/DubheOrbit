import type { Playback } from './recording-stream'
import { API_BASE_URL, http } from '@/lib/http'
import { chooseRecordingFile, writeRecordingFile } from './recording-file'

function wait(signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    signal.throwIfAborted()
    const cancel = () => {
      clearTimeout(timer)
      reject(signal.reason)
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', cancel)
      resolve()
    }, 2500)
    signal.addEventListener('abort', cancel, { once: true })
  })
}

/** 必须从保存按钮的点击事件直接调用。取消、关闭或撤权时不提交不完整的文件。 */
export async function exportRecording(playback: Playback, lifetime: AbortSignal) {
  if (!/^[\w-]{1,128}$/.test(playback.recordingId)) throw new Error('录像编号无效')
  const signal = AbortSignal.any([lifetime, AbortSignal.timeout(3_600_000)])
  signal.throwIfAborted()
  const file = await chooseRecordingFile(`${playback.recordingId}.mp4`)
  const path = `/remote/recordings/${playback.recordingId}/export`
  const headers = { 'X-Recording-Ticket': playback.playbackToken }
  for (;;) {
    signal.throwIfAborted()
    const status = await http.post<{ status: string; object?: string }>(path, {}, { signal, headers, silent: true })
    if (status.status === 'PREPARING') {
      await wait(signal)
      continue
    }
    if (status.status !== 'READY' || !status.object || !/^[0-9a-f-]{36}$/i.test(status.object))
      throw new Error('导出状态无效')
    const response = await fetch(`${API_BASE_URL}${path}/${status.object}`, {
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      signal
    })
    const declared = response.headers.get('content-length') ?? ''
    const bytes = /^\d+$/.test(declared) ? Number(declared) : NaN
    if (
      response.status !== 200 ||
      !response.body ||
      response.headers.get('content-type')?.split(';')[0].trim() !== 'video/mp4' ||
      !Number.isSafeInteger(bytes) ||
      bytes <= 0
    ) {
      await response.body?.cancel()
      throw new Error('录像下载响应或文件大小无效，请重新验证播放权限后再试')
    }
    signal.throwIfAborted()
    await writeRecordingFile(response.body, file, signal, bytes)
    return
  }
}
