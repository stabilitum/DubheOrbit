import { useEffect, useRef, useState } from 'react'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { getSessionSignal } from '@/lib/auth-session'
import { Button } from '@/components/ui/button'
import { exportRecording } from '@/lib/api/recording-export'
import { streamRecording, type Playback } from '@/lib/api/recording-stream'

function Video({ playback }: { playback: Playback }) {
  const ref = useRef<HTMLVideoElement>(null)
  const [message, setMessage] = useState('正在读取播放清单…')
  useEffect(() => {
    const stop = new AbortController()
    try {
      if (ref.current)
        streamRecording(ref.current, playback, AbortSignal.any([getSessionSignal(), stop.signal]), setMessage)
    } catch (error) {
      setMessage(error instanceof Error ? error.message : '无法打开播放器')
    }
    return () => stop.abort()
  }, [playback])
  return (
    <>
      <p role="status">{message}</p>
      <video ref={ref} controls playsInline aria-label="远程会话录像" className="max-h-[70dvh] w-full bg-black" />
    </>
  )
}

export function RecordingPlayer({
  title,
  playback,
  error,
  exportOnly,
  close
}: {
  title: string
  playback?: Playback
  error?: string
  exportOnly?: boolean
  close: () => void
}) {
  const transfer = useRef<AbortController | null>(null)
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState('')
  useEffect(() => () => transfer.current?.abort(), [playback])
  async function save() {
    if (!playback || transfer.current) return
    const controller = new AbortController()
    transfer.current = controller
    const signal = AbortSignal.any([controller.signal, getSessionSignal()])
    setSaving(true)
    setMessage('正在准备导出…')
    try {
      await exportRecording(playback, signal)
      if (!signal.aborted) setMessage('录像已保存')
    } catch (failure) {
      if (!signal.aborted)
        setMessage(
          failure instanceof DOMException && failure.name === 'AbortError'
            ? '已取消保存'
            : failure instanceof Error
              ? failure.message
              : '导出失败'
        )
    } finally {
      if (!signal.aborted) setSaving(false)
      transfer.current = null
    }
  }
  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open) close()
      }}
    >
      <DialogContent className="sm:max-w-5xl">
        <DialogHeader>
          <DialogTitle>{exportOnly ? '录像导出' : '录像回放'}</DialogTitle>
          <DialogDescription>{title}</DialogDescription>
        </DialogHeader>
        {playback ? (
          <>
            {!exportOnly && <Video playback={playback} />}
            <Button disabled={saving} onClick={() => void save()}>
              保存 MP4
            </Button>
            {message && <p role="status">{message}</p>}
          </>
        ) : (
          <p role="status">{error ?? '正在验证录像播放权限…'}</p>
        )}
      </DialogContent>
    </Dialog>
  )
}
